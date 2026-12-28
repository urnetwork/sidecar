//go:build windows && !sidecar_http && !sidecar_page && !ios_extension

// A store's lock on Windows: LockFileEx, exclusive, failing at once while another has it. Windows drops it when the
// process dies.

package sidecar

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// Takes the lock on file, or ErrStorageHeld while another handle holds it.
func lockStorageOsFile(file *os.File) error {
	overlapped := &windows.Overlapped{}
	err := windows.LockFileEx(windows.Handle(file.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, overlapped)
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return ErrStorageHeld
	}
	return storageFsError(err)
}

// Gives up the lock on file at once, which Windows may do only later when the file merely closes.
func unlockStorageOsFile(file *os.File) error {
	return storageFsError(windows.UnlockFileEx(windows.Handle(file.Fd()), 0, 1, 0, &windows.Overlapped{}))
}
