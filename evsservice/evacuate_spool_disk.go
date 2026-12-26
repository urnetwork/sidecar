//go:build !js && !android

package evsservice

import "os"

// EvacuatorSettings.SpoolByteCount's default.
const evacuateSpoolByteCount = 1024 * 1024 * 1024

// A spool in a file of its own.
type spoolDiskFile struct {
	*os.File
}

// A new file in directory, the system's temporary directory when empty.
func openSpoolFile(directory string) (spoolFile, error) {
	file, err := os.CreateTemp(directory, "evs-evacuate-*.spool")
	if err != nil {
		return nil, err
	}
	return &spoolDiskFile{File: file}, nil
}

// Closes and removes the file.
func (self *spoolDiskFile) Close() error {
	err := self.File.Close()
	if removeErr := os.Remove(self.Name()); err == nil {
		err = removeErr
	}
	return err
}
