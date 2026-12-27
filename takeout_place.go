//go:build !js && !sidecar_http && !ios_extension

// A directory of this computer as the place of a takeout, for ur's daemon, for `ur` and for a Mac app that reads for
// itself.

package sidecar

import (
	"os"
	"path/filepath"
)

// The place that dir is, an absolute directory that is there. The copy gets a folder of its own in it. FreeByteCount is
// read at each call.
func (self *Takeout) DirPlace(dir string) (*TakeoutPlace, error) {
	if !filepath.IsAbs(dir) {
		return nil, &TakeoutError{Problem: TakeoutProblemFolder}
	}
	dir = filepath.Clean(dir)
	info, err := os.Stat(dir)
	if err != nil {
		return nil, &TakeoutError{Problem: TakeoutProblemFolder, Err: err}
	}
	if !info.IsDir() {
		return nil, &TakeoutError{Problem: TakeoutProblemFolder}
	}
	folder, err := NewStorageDirFolder(dir)
	if err != nil {
		return nil, &TakeoutError{Problem: TakeoutProblemFolder, Err: err}
	}
	return &TakeoutPlace{Folder: folder, Id: dir, Name: dir, Path: dir, FreeByteCount: func() int64 {
		if free, ok := harnessKeptFreeByteCount(dir); ok {
			return free
		}
		return -1
	}}, nil
}
