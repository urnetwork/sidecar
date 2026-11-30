//go:build !unix && !windows

// A local snapshot directory's lock where the system has no file lock (snapshot_file.go): js and wasip1, which no
// edge runs on. Refused, the closed direction, so no edge there could write a directory another process holds.

package dnsservice

import (
	"errors"
	"io"
)

// Refuses: this system has no lock to take.
func lockDnsSnapshotDirectory(path string) (io.Closer, error) {
	return nil, errors.New("dns snapshot: this system has no file lock")
}
