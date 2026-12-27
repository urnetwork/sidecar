//go:build (darwin || linux || windows) && !sidecar_http && !sidecar_page && !ios_extension

package sidecar

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// The disk that the stores' directory is on, or will be once the first store opens: that of the nearest folder above it
// that stands. Nothing is made (storageFsSpace, storage_home_mover.go).
func (self *storageOsFs) FreeSpace() (*StorageDiskSpace, error) {
	path := self.directory
	for {
		directory, err := os.Open(path)
		if err == nil {
			defer directory.Close()
			return storageOsDiskSpace(directory)
		}
		parent := filepath.Dir(path)
		if !errors.Is(err, fs.ErrNotExist) || parent == path {
			return nil, storageFsError(err)
		}
		path = parent
	}
}
