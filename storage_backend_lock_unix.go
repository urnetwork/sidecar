//go:build (darwin || linux) && !sidecar_http && !sidecar_page && !ios_extension

// A store's lock on darwin and Linux, and so on iOS and Android: an exclusive flock that fails at once while another has
// it. The lock belongs to the open file, so a second open is refused even in the same process, and the kernel drops it
// when the process dies.

package sidecar

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// Takes the lock on file, or ErrStorageHeld while another open of it holds it.
func lockStorageOsFile(file *os.File) error {
	err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return ErrStorageHeld
	}
	return storageFsError(err)
}

// Gives up the lock on file, whoever else holds a copy of the open file.
func unlockStorageOsFile(file *os.File) error {
	return storageFsError(unix.Flock(int(file.Fd()), unix.LOCK_UN))
}
