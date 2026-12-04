//go:build (darwin || linux || windows) && !sidecar_http && !sidecar_page && !ios_extension

package sidecar

import (
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"
)

type storageOsTestDirectory struct {
	entry os.DirEntry
	err   error
}

func (self *storageOsTestDirectory) ReadDir(count int) ([]os.DirEntry, error) {
	return []os.DirEntry{self.entry}, self.err
}

func (self *storageOsTestDirectory) Close() error {
	return nil
}

func TestStorageBackendDiskDirectoryRefusesPartialRead(t *testing.T) {
	info, err := os.Stat(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const path = "/storage-test-private-dir"
	directory := &storageOsDirectory{file: &storageOsTestDirectory{
		entry: fs.FileInfoToDirEntry(info),
		err:   &fs.PathError{Op: "readdir", Path: path, Err: fs.ErrPermission},
	}}
	names, err := directory.Next(2)
	if !errors.Is(err, fs.ErrPermission) || len(names) != 0 {
		t.Fatalf("a partial read returned %v, %v", names, err)
	}
	if strings.Contains(err.Error(), path) {
		t.Fatalf("the error exposes the system path: %v", err)
	}
}
