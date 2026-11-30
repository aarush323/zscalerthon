//go:build !linux

package audit

import "os"

// syncFile flushes the file's data to disk. Non-Linux platforms have no fdatasync in golang.org/x/sys/unix, so this
// falls back to fsync, which is stronger (it also flushes metadata). This is the developer/demo path; the shipped
// container is Linux.
func syncFile(f *os.File) error { return f.Sync() }
