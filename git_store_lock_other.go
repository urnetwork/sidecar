//go:build !ios_extension && !sidecar_http && !unix && !windows

package sidecar

import (
	"errors"
	"os"
	"syscall"
)

// No lock between processes here, so no store: its commands keep their own objects.
func gitLockFile(file *os.File, exclusive bool) (bool, error) {
	return false, errors.ErrUnsupported
}

// Nothing is locked here.
func gitUnlockFile(file *os.File) {}

// Whether err says the disk, or this user's quota on it, has no room.
func gitOsDiskFull(err error) bool {
	return errors.Is(err, syscall.ENOSPC)
}
