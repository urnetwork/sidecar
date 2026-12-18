//go:build !unix && !windows

// No update lock on a system with neither flock nor LockFileEx: every check refuses, since two could lower the floor.

package main

import (
	"errors"
	"os"
)

func urUpdateLockFile(file *os.File, wait bool) (bool, error) {
	return false, errors.New("no file lock on this system, so the update state cannot be kept")
}
