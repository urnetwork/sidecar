//go:build !sidecar_http && !ios_extension

// One picked file as a folder that holds only it, so that a takeout's .zip or an export in one .tar is read as a folder of
// them is. It takes no file: what is brought back is only read.

package sidecar

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// The folder that holds the file of path alone.
type storageFileFolder struct {
	path string
}

// What stands at path, a directory or one file, for reading. fs.ErrNotExist where nothing does.
func OpenStoragePicked(path string) (StorageFolder, error) {
	if path == "" || !filepath.IsAbs(path) {
		return nil, fmt.Errorf("%w: no absolute path", ErrStorageFolderName)
	}
	path = filepath.Clean(path)
	info, err := os.Stat(path)
	switch {
	case err != nil:
		return nil, err
	case info.IsDir():
		return NewStorageDirFolder(path)
	case !info.Mode().IsRegular():
		return nil, fmt.Errorf("%w: neither a directory nor a file", ErrStorageFolderName)
	}
	return &storageFileFolder{path: path}, nil
}

// Refused: the picked file is only read.
func (self *storageFileFolder) CreateFile(name string) (StorageFolderWriter, error) {
	return nil, fs.ErrPermission
}

// See StorageFolder. Only the file's own name is there.
func (self *storageFileFolder) OpenFile(name string) (io.ReadCloser, int64, error) {
	if name != filepath.Base(self.path) {
		return nil, 0, fs.ErrNotExist
	}
	file, err := os.Open(self.path)
	if err != nil {
		return nil, 0, err
	}
	info, err := file.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fs.ErrNotExist
	}
	if err != nil {
		file.Close()
		return nil, 0, err
	}
	return file, info.Size(), nil
}

// See StorageFolder. The file alone, at the top.
func (self *storageFileFolder) ListFiles(prefix string, visit func(name string, byteCount int64) error) error {
	if prefix != "" {
		return nil
	}
	info, err := os.Stat(self.path)
	if err != nil {
		return err
	}
	return visit(filepath.Base(self.path), info.Size())
}
