//go:build !windows

package sidecar

import "os"

// Cuts a file opened O_APPEND to byteCount. What is appended next lands at the new end.
func truncateAppendFile(file *os.File, byteCount int64) error {
	return file.Truncate(byteCount)
}
