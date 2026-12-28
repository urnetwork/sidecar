//go:build !js && !sidecar_http && !ios_extension

// A directory of this computer as the place of a takeout, for ur's daemon, for `ur` and for a Mac app that reads for
// itself.

package sidecar

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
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
		problem := TakeoutProblemFolder
		if state, keptErr := self.kept(); keptErr == nil && state.Copy != nil && state.Copy.PlaceId == dir {
			// the stopped copy's, on a disk that was taken out
			problem = TakeoutProblemFolderGone
		}
		return nil, &TakeoutError{Problem: problem, Err: err}
	}
	if !info.IsDir() {
		return nil, &TakeoutError{Problem: TakeoutProblemFolder}
	}
	folder, err := NewStorageDirFolder(dir)
	if err != nil {
		return nil, takeoutPlaceError(err)
	}
	return &TakeoutPlace{Folder: &takeoutDirFolder{StorageFolder: folder, path: dir, info: info}, Id: dir, Name: dir, Path: dir, FreeByteCount: func() int64 {
		if free, ok := harnessKeptFreeByteCount(dir); ok {
			return free
		}
		return -1
	}}, nil
}

// A directory that has to stay the one that was picked: a disk that is taken out leaves the folder it was mounted at, or
// a path that writing would make again, both on the computer's own disk.
type takeoutDirFolder struct {
	StorageFolder
	path string
	info os.FileInfo
}

// See StorageFolder. Refused once the place is another one.
func (self *takeoutDirFolder) CreateFile(name string) (StorageFolderWriter, error) {
	if err := self.check(); err != nil {
		return nil, err
	}
	file, err := self.StorageFolder.CreateFile(name)
	if err != nil {
		return nil, err
	}
	return &takeoutDirWriter{StorageFolderWriter: file, folder: self}, nil
}

// See StorageFolderRemover.
func (self *takeoutDirFolder) RemoveFile(name string) error {
	if err := self.check(); err != nil {
		return err
	}
	return self.StorageFolder.(StorageFolderRemover).RemoveFile(name)
}

// Refuses once the path is another directory than the one that was picked.
func (self *takeoutDirFolder) check() error {
	if info, err := os.Stat(self.path); err != nil || !os.SameFile(info, self.info) {
		return fmt.Errorf("%w: %s", errTakeoutPlaceGone, self.path)
	}
	return nil
}

// A file that is published only where its folder still is the one it was made in.
type takeoutDirWriter struct {
	StorageFolderWriter
	folder *takeoutDirFolder
}

// Gives the file the time of what it is a copy of, where the folder can.
func (self *takeoutDirWriter) SetTime(modified time.Time) {
	if timed, ok := self.StorageFolderWriter.(takeoutTimedWriter); ok {
		timed.SetTime(modified)
	}
}

// Publishes the file, unless the place is another one by now.
func (self *takeoutDirWriter) Commit() error {
	if err := self.folder.check(); err != nil {
		return err
	}
	return self.StorageFolderWriter.Commit()
}
