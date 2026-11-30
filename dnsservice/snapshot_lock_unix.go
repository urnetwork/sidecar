//go:build unix

// A local snapshot directory's lock on unix (snapshot_file.go): an exclusive flock on its lock file, failing at once
// while another holds it. flock binds the lock to the open file, so a second open fails it even in one process,
// and the kernel drops it when the holding process dies, so a crashed block never leaves its successor waiting.

package dnsservice

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// Takes the lock file at path, made when missing. ErrDnsSnapshotHeld while another open file holds it.
func lockDnsSnapshotDirectory(path string) (io.Closer, error) {
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, dnsSnapshotFileMode)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		file.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrDnsSnapshotHeld
		}
		return nil, err
	}
	return file, nil
}
