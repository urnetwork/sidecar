//go:build !ios_extension

package sidecar

import (
	"os"

	"golang.org/x/sys/unix"
)

// Leaves an exported file to evsExportSyncFolder, whose one call takes every file with it.
func evsExportSyncFile(file *os.File) error { return nil }

// Has everything written so far to the disk that holds dir there to stay.
func evsExportSyncFolder(dir string) error {
	folder, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer folder.Close()
	return os.NewSyscallError("syncfs", unix.Syncfs(int(folder.Fd())))
}
