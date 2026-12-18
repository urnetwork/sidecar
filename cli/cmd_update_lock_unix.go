//go:build unix

// The person's update lock (DESIGN-COMPUTE §45.10) on a Unix system: an exclusive flock on update.lock beside their
// update state, which the kernel drops when its holder dies.

package main

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// Takes the lock on file: at once or not at all, or with wait, once its holder lets it go. false when it is held and
// wait is not set.
func urUpdateLockFile(file *os.File, wait bool) (bool, error) {
	how := unix.LOCK_EX
	if !wait {
		how |= unix.LOCK_NB
	}
	for {
		err := unix.Flock(int(file.Fd()), how)
		switch {
		case err == nil:
			return true, nil
		case errors.Is(err, unix.EINTR):
			continue
		case errors.Is(err, unix.EWOULDBLOCK):
			return false, nil
		}
		return false, err
	}
}
