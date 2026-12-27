//go:build !ios_extension

package sidecar

import (
	"os"
	"syscall"
)

// Hands an exported file to the drive, whose cache is not flushed for each of them: that takes some 20 ms a file.
func evsExportSyncFile(file *os.File) error {
	for {
		if err := syscall.Fsync(int(file.Fd())); err != syscall.EINTR {
			return os.NewSyscallError("fsync", err)
		}
	}
}

// Has what evsExportSyncFile handed to the drive that holds dir there to stay: the full sync of one file of it flushes
// the drive's cache, as git's batch mode has it.
func evsExportSyncFolder(dir string) error {
	marker, err := os.CreateTemp(dir, "tmp-")
	if err != nil {
		return err
	}
	defer os.Remove(marker.Name())
	defer marker.Close()
	return marker.Sync()
}
