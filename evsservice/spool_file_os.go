//go:build !js

package evsservice

import (
	"errors"
	"os"
)

// The most kept records' bytes an evacuation run spools by default: 1 GiB of local disk.
func defaultSpoolByteCount() int64 {
	return 1024 * 1024 * 1024
}

// A file of the system's, gone at its Close.
type osSpoolFile struct {
	*os.File
}

// Closes and removes the file.
func (self *osSpoolFile) Close() error {
	return errors.Join(self.File.Close(), os.Remove(self.File.Name()))
}

// A new spool file in directory, the system's temporary directory when empty.
func openSpoolFile(directory string) (spoolFile, error) {
	file, err := os.CreateTemp(directory, "evs-evacuate-*.spool")
	if err != nil {
		return nil, err
	}
	return &osSpoolFile{File: file}, nil
}
