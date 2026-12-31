//go:build !ios_extension && !sidecar_http && unix

package sidecar

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// Takes a lock on file, shared or exclusive, at once or not at all: false while another open of the file holds one
// against it. The kernel drops it when the file closes or its process dies.
func gitLockFile(file *os.File, exclusive bool) (bool, error) {
	how := unix.LOCK_SH | unix.LOCK_NB
	if exclusive {
		how = unix.LOCK_EX | unix.LOCK_NB
	}
	for {
		err := unix.Flock(int(file.Fd()), how)
		switch {
		case err == nil:
			return true, nil
		case errors.Is(err, unix.EWOULDBLOCK):
			return false, nil
		case !errors.Is(err, unix.EINTR):
			return false, err
		}
	}
}

// Gives up the lock on file at once, whoever else has a copy of the open file: a program that this process is starting
// has one until its own image runs, and closing the file alone would leave the lock with it.
func gitUnlockFile(file *os.File) {
	unix.Flock(int(file.Fd()), unix.LOCK_UN)
}

// Whether err says the disk, or this user's quota on it, has no room.
func gitOsDiskFull(err error) bool {
	return errors.Is(err, unix.ENOSPC) || errors.Is(err, unix.EDQUOT)
}
