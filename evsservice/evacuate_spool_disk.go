//go:build !js

package evsservice

import (
	"errors"
	"os"
	"runtime"
)

// EvacuatorSettings.SpoolByteCount's default.
const evacuateSpoolByteCount = 1024 * 1024 * 1024

// A host on Android that names no TemporaryDirectory: the system's, /data/local/tmp, is no app's to write.
var ErrSpoolDirectory = errors.New("evs: this host names no temporary directory, and Android has none for an app")

// A spool in a file of its own.
type spoolDiskFile struct {
	*os.File
}

// See newEvacuateSpool.
func openSpoolFile(directory string) (spoolFile, error) {
	return openSpoolFileOn(runtime.GOOS, directory)
}

// openSpoolFile on system, a GOOS.
func openSpoolFileOn(system string, directory string) (spoolFile, error) {
	if directory == "" && system == "android" {
		return nil, ErrSpoolDirectory
	}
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
