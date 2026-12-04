//go:build (darwin || linux || windows) && !sidecar_http && !sidecar_page && !ios_extension

package sidecar

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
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

// Each opener must make the standing ancestor durable before building under it.
func TestStorageBackendDiskRetriesAnAncestorSyncBeforeOpening(t *testing.T) {
	parent := t.TempDir()
	ancestor := filepath.Join(parent, "ancestor")
	descendant := filepath.Join(ancestor, "descendant")
	storeDirectory := filepath.Join(descendant, "store")
	syncErr := fmt.Errorf("parent sync failed: %w", fs.ErrPermission)
	open := func(failSync error) error {
		t.Helper()
		syncedParent := false
		disk := &storageOsFs{directory: storeDirectory, directorySync: func(path string) error {
			if path != parent {
				return nil
			}
			syncedParent = true
			if _, err := os.Stat(descendant); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("a descendant exists before its ancestor is durable: %v", err)
			}
			return failSync
		}}
		root, err := disk.OpenStorageRoot("network")
		if !syncedParent {
			t.Error("the opener did not sync the parent")
		}
		if root != nil {
			if closeErr := root.Close(); closeErr != nil {
				t.Fatal(closeErr)
			}
		}
		return err
	}
	for attempt := range 2 {
		if err := open(syncErr); !errors.Is(err, syncErr) {
			t.Fatalf("open %d returned %v", attempt+1, err)
		}
		info, err := os.Stat(ancestor)
		if err != nil || !info.IsDir() {
			t.Fatalf("open %d did not leave a visible ancestor: %v", attempt+1, err)
		}
	}
	if err := open(nil); err != nil {
		t.Fatal(err)
	}
}
