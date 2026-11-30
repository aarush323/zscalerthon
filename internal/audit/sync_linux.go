//go:build linux

package audit

import (
	"os"

	"golang.org/x/sys/unix"
)

// syncFile flushes the file's data to disk. On Linux this is fdatasync, which skips the metadata flush the audit
// chain does not depend on (the record cannot be read back without its data block).
func syncFile(f *os.File) error { return unix.Fdatasync(int(f.Fd())) }
