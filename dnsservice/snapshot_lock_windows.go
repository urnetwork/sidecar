//go:build windows

// A local snapshot directory's lock on Windows (snapshot_file.go): LockFileEx on its lock file, exclusive and
// failing at once while another holds it, held for the file's life and dropped by the system when the holding
// process dies.

package dnsservice

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/windows"
)

// Takes the lock file at path, made when missing. ErrDnsSnapshotHeld while another handle holds it.
func lockDnsSnapshotDirectory(path string) (io.Closer, error) {
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, dnsSnapshotFileMode)
	if err != nil {
		return nil, err
	}
	overlapped := &windows.Overlapped{}
	err = windows.LockFileEx(windows.Handle(file.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, overlapped)
	if err != nil {
		file.Close()
		if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return nil, ErrDnsSnapshotHeld
		}
		return nil, err
	}
	return file, nil
}
