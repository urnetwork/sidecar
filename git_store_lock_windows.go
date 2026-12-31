//go:build !ios_extension && !sidecar_http && windows

package sidecar

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// Takes a lock on file, shared or exclusive, at once or not at all: false while another handle of the file holds one
// against it. Windows drops it when the file closes or its process dies.
func gitLockFile(file *os.File, exclusive bool) (bool, error) {
	flags := uint32(windows.LOCKFILE_FAIL_IMMEDIATELY)
	if exclusive {
		flags |= windows.LOCKFILE_EXCLUSIVE_LOCK
	}
	err := windows.LockFileEx(windows.Handle(file.Fd()), flags, 0, 1, 0, &windows.Overlapped{})
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return false, nil
	}
	return err == nil, err
}

// Gives up the lock on file at once, which Windows may do only later when the file merely closes.
func gitUnlockFile(file *os.File) {
	windows.UnlockFileEx(windows.Handle(file.Fd()), 0, 1, 0, &windows.Overlapped{})
}

// Whether err says the disk, or this user's quota on it, has no room.
func gitOsDiskFull(err error) bool {
	return errors.Is(err, windows.ERROR_DISK_FULL) || errors.Is(err, windows.ERROR_HANDLE_DISK_FULL) ||
		errors.Is(err, windows.ERROR_DISK_QUOTA_EXCEEDED)
}
