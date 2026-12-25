//go:build !js

package evsservice

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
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

// See io.ReaderAt.
func (self *osSpoolFile) ReadAt(bytes []byte, offset int64) (int, error) {
	count, err := self.File.ReadAt(bytes, offset)
	return count, spoolError(err)
}

// See io.WriterAt.
func (self *osSpoolFile) WriteAt(bytes []byte, offset int64) (int, error) {
	count, err := self.File.WriteAt(bytes, offset)
	return count, spoolError(err)
}

// See os.File.
func (self *osSpoolFile) Truncate(size int64) error {
	return spoolError(self.File.Truncate(size))
}

// Closes and removes the file.
func (self *osSpoolFile) Close() error {
	return errors.Join(spoolError(self.File.Close()), spoolError(os.Remove(self.File.Name())))
}

// err without the file's path. A held store's device logs what its jobs fail with, and the system's temporary directory
// may stand in its person's own folder, whose name is theirs (I-13).
func spoolError(err error) error {
	var pathError *fs.PathError
	if err == io.EOF || !errors.As(err, &pathError) {
		return err
	}
	return fmt.Errorf("spool: %s: %w", pathError.Op, pathError.Err)
}

// A new spool file in place's directory, the system's temporary one when empty.
func openSpoolFile(place spoolPlace) (spoolFile, error) {
	file, err := os.CreateTemp(place.directory, "evs-evacuate-*.spool")
	if err != nil {
		return nil, spoolError(err)
	}
	return &osSpoolFile{File: file}, nil
}
