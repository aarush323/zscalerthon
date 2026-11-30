//go:build !linux && !darwin

package audit

import "os"

// fdatasync flushes the file's data to stable storage. Other platforms have no portable fdatasync, so the platform's
// whole-file Sync stands in for it.
func fdatasync(f *os.File) error {
	return f.Sync()
}
