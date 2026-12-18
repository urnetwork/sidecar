//go:build windows

// The person's update lock (DESIGN-COMPUTE §45.10) on Windows: LockFileEx, exclusive, on update.lock beside their
// update state, which the system drops when its holder dies. No daily check runs here, so only `ur update` takes it.

package main

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// Takes the lock on file: at once or not at all, or with wait, once its holder lets it go. false when it is held and
// wait is not set.
func urUpdateLockFile(file *os.File, wait bool) (bool, error) {
	flags := uint32(windows.LOCKFILE_EXCLUSIVE_LOCK)
	if !wait {
		flags |= windows.LOCKFILE_FAIL_IMMEDIATELY
	}
	err := windows.LockFileEx(windows.Handle(file.Fd()), flags, 0, 1, 0, &windows.Overlapped{})
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return false, nil
	}
	return err == nil, err
}
