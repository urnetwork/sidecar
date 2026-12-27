//go:build !js

package evsservice

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"runtime"
)

// A host on Android that names no TemporaryDirectory: the system's, /data/local/tmp, is no app's to write.
var ErrSpoolDirectory = errors.New("evs: this host names no temporary directory, and Android has none for an app")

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
	return &fs.PathError{Op: pathError.Op, Path: "spool", Err: pathError.Err}
}

// A new spool file in place's directory, the system's temporary one when empty.
func openSpoolFile(place spoolPlace) (spoolFile, error) {
	return openSpoolFileOn(runtime.GOOS, place)
}

// openSpoolFile on system, a GOOS.
func openSpoolFileOn(system string, place spoolPlace) (spoolFile, error) {
	if place.directory == "" && system == "android" {
		return nil, ErrSpoolDirectory
	}
	file, err := os.CreateTemp(place.directory, "evs-evacuate-*.spool")
	if err != nil {
		return nil, spoolError(err)
	}
	return &osSpoolFile{File: file}, nil
}
