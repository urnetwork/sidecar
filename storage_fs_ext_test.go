//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// StorageFs's contract (storage_fs.go; sidecartest/storagefssuite), run the same on sidecartest's FakeFs and on this
// system's disk, so the fake that stands for a disk in every other test behaves as one (D-TEST-2), and what this system's
// disk alone has: links and modes.

package sidecar_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/storagefssuite"
)

// Everything storagefssuite asks of a disk.
func TestStorageBackendDiskConforms(t *testing.T) {
	storagefssuite.Run(t, func() sidecar.StorageFs { return sidecartest.NewFakeFs(nil, nil) })
	storagefssuite.Run(t, func() sidecar.StorageFs {
		osFs, err := sidecar.NewStorageOsFs(filepath.Join(t.TempDir(), "state", "store"))
		if err != nil {
			t.Fatal(err)
		}
		return osFs
	})
}

// The contract on a disk that is there once, each check in a store of its own beside the others'.
func TestStorageBackendDiskContract(t *testing.T) {
	osFs, err := sidecar.NewStorageOsFs(filepath.Join(t.TempDir(), "state", "store"))
	if err != nil {
		t.Fatal(err)
	}
	storagefssuite.RunNamed(t, "fake", sidecartest.NewFakeFs(nil, nil))
	storagefssuite.RunNamed(t, "system", osFs)
}

// No name and no link leads out of a store on this system's disk.
func TestStorageBackendDiskKeepsToItsStore(t *testing.T) {
	directory := t.TempDir()
	storageFs, err := sidecar.NewStorageOsFs(directory)
	if err != nil {
		t.Fatal(err)
	}
	root, err := storageFs.OpenStorageRoot(storageTestDirectory)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := os.WriteFile(filepath.Join(directory, "outside"), []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(directory, "outside"), filepath.Join(directory, storageTestDirectory, "link")); err != nil {
		t.Skipf("this system makes no links: %v", err)
	}
	if err := os.Symlink("..", filepath.Join(directory, storageTestDirectory, "up")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"../outside", "link", "up/outside"} {
		if _, err := root.OpenFile(name); err == nil {
			t.Errorf("%s was read", name)
		}
	}
	if info, err := root.Lstat("link"); err != nil || info.Kind != sidecar.StorageFileOther {
		t.Errorf("a link is %+v, %v", info, err)
	}
	if _, err := sidecar.NewStorageOsFs("relative/store"); err == nil {
		t.Error("a relative store directory was taken")
	}
}

// What a store makes is its user's alone.
func TestStorageBackendDiskIsTheUsersAlone(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "store")
	storageFs, err := sidecar.NewStorageOsFs(directory)
	if err != nil {
		t.Fatal(err)
	}
	backend := openTestStorage(t, storageFs, nil)
	putStorageTestObject(t, storageTestCluster(t, backend), "head/a/b", "v1")
	err = filepath.WalkDir(directory, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
			t.Errorf("%s is %v", path, info.Mode())
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
