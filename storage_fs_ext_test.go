//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// StorageFs's contract (storage_fs.go), run the same on sidecartest's FakeFs and on this system's disk, so the fake that
// stands for a disk in every other test behaves as one (D-TEST-2).

package sidecar_test

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Runs check on a store's directory of each kind of disk.
func eachStorageFs(t *testing.T, check func(t *testing.T, name string, storageFs sidecar.StorageFs, root sidecar.StorageRoot)) {
	t.Helper()
	osFs, err := sidecar.NewStorageOsFs(filepath.Join(t.TempDir(), "state", "store"))
	if err != nil {
		t.Fatal(err)
	}
	for name, storageFs := range map[string]sidecar.StorageFs{"fake": sidecartest.NewFakeFs(nil, nil), "system": osFs} {
		root, err := storageFs.OpenStorageRoot(storageTestDirectory)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		check(t, name, storageFs, root)
		if err := root.Close(); err != nil {
			t.Fatalf("%s: close: %v", name, err)
		}
	}
}

func writeStorageTestFile(t *testing.T, root sidecar.StorageRoot, name string, content string) {
	t.Helper()
	file, err := root.CreateFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteAt([]byte(content), 0); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(file.Sync(), file.Close()); err != nil {
		t.Fatal(err)
	}
}

func readStorageTestFile(t *testing.T, root sidecar.StorageRoot, name string) string {
	t.Helper()
	file, err := root.OpenFile(name)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	defer file.Close()
	info, err := file.Info()
	if err != nil || info.Kind != sidecar.StorageFileRegular {
		t.Fatalf("%s: %+v, %v", name, info, err)
	}
	content := make([]byte, info.ByteCount)
	if _, err := file.ReadAt(content, 0); err != nil && err != io.EOF {
		t.Fatalf("%s: %v", name, err)
	}
	return string(content)
}

// Names that are not there, names that are taken, and each kind's own calls.
func TestStorageBackendDiskNames(t *testing.T) {
	eachStorageFs(t, func(t *testing.T, name string, storageFs sidecar.StorageFs, root sidecar.StorageRoot) {
		writeStorageTestFile(t, root, "file", "content")
		if err := root.MakeDirectory("directory"); err != nil {
			t.Fatal(err)
		}
		writeStorageTestFile(t, root, "directory/inner", "inner")

		for _, missing := range []string{"none", "directory/none", "none/none", "file/under"} {
			_, lstatErr := root.Lstat(missing)
			_, openErr := root.OpenFile(missing)
			_, directoryErr := root.OpenDirectory(missing)
			for what, err := range map[string]error{
				"lstat": lstatErr, "open": openErr, "directory": directoryErr, "remove": root.Remove(missing),
				"remove directory": root.RemoveDirectory(missing), "sync": root.SyncDirectory(missing),
			} {
				if !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("%s: %s of %s: %v", name, what, missing, err)
				}
			}
		}
		_, createErr := root.CreateFile("file")
		_, createOverErr := root.CreateFile("directory")
		for what, err := range map[string]error{
			"create": createErr, "create over a directory": createOverErr,
			"make": root.MakeDirectory("directory"), "make over a file": root.MakeDirectory("file"),
		} {
			if !errors.Is(err, fs.ErrExist) {
				t.Errorf("%s: %s: %v", name, what, err)
			}
		}
		if _, err := root.CreateFile("none/file"); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: create under no directory: %v", name, err)
		}
		if err := root.Rename("none", "other"); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: rename of none: %v", name, err)
		}
		if err := root.Rename("file", "none/file"); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: rename to no directory: %v", name, err)
		}
		for what, err := range map[string]error{
			"a directory as a file": root.Remove("directory"), "a file as a directory": root.RemoveDirectory("file"),
			"a directory that holds one": root.RemoveDirectory("directory"), "a file over a directory": root.Rename("file", "directory"),
		} {
			if err == nil {
				t.Errorf("%s: %s went through", name, what)
			}
		}
		info, err := root.Lstat("file")
		if err != nil || info.Kind != sidecar.StorageFileRegular || info.ByteCount != 7 {
			t.Errorf("%s: lstat of a file: %+v, %v", name, info, err)
		}
		if info, err := root.Lstat("directory"); err != nil || info.Kind != sidecar.StorageFileDirectory {
			t.Errorf("%s: lstat of a directory: %+v, %v", name, info, err)
		}
		if err := errors.Join(root.Remove("directory/inner"), root.SyncDirectory("directory"), root.RemoveDirectory("directory"), root.SyncDirectory(".")); err != nil {
			t.Errorf("%s: removed in turn: %v", name, err)
		}
		if got := readStorageTestFile(t, root, "file"); got != "content" {
			t.Errorf("%s: the file holds %q", name, got)
		}
	})
}

// A rename takes a file's place at once, and whoever has either file open goes on with it.
func TestStorageBackendDiskRenames(t *testing.T) {
	eachStorageFs(t, func(t *testing.T, name string, storageFs sidecar.StorageFs, root sidecar.StorageRoot) {
		if err := root.MakeDirectory("d"); err != nil {
			t.Fatal(err)
		}
		writeStorageTestFile(t, root, "new", "the new file")
		writeStorageTestFile(t, root, "d/old", "the old file")
		old, err := root.OpenFile("d/old")
		if err != nil {
			t.Fatal(err)
		}
		if err := root.Rename("new", "d/old"); err != nil {
			t.Fatalf("%s: over an open file: %v", name, err)
		}
		if got := readStorageTestFile(t, root, "d/old"); got != "the new file" {
			t.Errorf("%s: the name holds %q", name, got)
		}
		if _, err := root.Lstat("new"); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: the old name: %v", name, err)
		}
		if err := root.Remove("d/old"); err != nil {
			t.Fatal(err)
		}
		content := make([]byte, 64)
		count, err := old.ReadAt(content, 0)
		if err != io.EOF || string(content[:count]) != "the old file" {
			t.Errorf("%s: the open file holds %q, %v", name, content[:count], err)
		}
		if err := old.Close(); err != nil {
			t.Error(err)
		}
	})
}

// Every name once, whatever each read asks for.
func TestStorageBackendDiskLists(t *testing.T) {
	eachStorageFs(t, func(t *testing.T, name string, storageFs sidecar.StorageFs, root sidecar.StorageRoot) {
		if err := errors.Join(root.MakeDirectory("d"), root.MakeDirectory("d/sub"), root.MakeDirectory("empty")); err != nil {
			t.Fatal(err)
		}
		want := []string{"sub/"}
		for _, file := range []string{"a", "b", "c", "e"} {
			writeStorageTestFile(t, root, "d/"+file, file)
			want = append(want, file)
		}
		slices.Sort(want)
		for count := 1; count < 8; count += 1 {
			directory, err := root.OpenDirectory("d")
			if err != nil {
				t.Fatal(err)
			}
			got := []string{}
			for {
				entries, err := directory.Next(count)
				if err == io.EOF {
					break
				}
				if err != nil || len(entries) == 0 || count < len(entries) {
					t.Fatalf("%s: %d names of %d, %v", name, len(entries), count, err)
				}
				for _, entry := range entries {
					if entry.Kind == sidecar.StorageFileDirectory {
						entry.Name += "/"
					}
					got = append(got, entry.Name)
				}
			}
			if err := directory.Close(); err != nil {
				t.Error(err)
			}
			slices.Sort(got)
			if !slices.Equal(got, want) {
				t.Errorf("%s: %q, want %q", name, got, want)
			}
		}
		directory, err := root.OpenDirectory("empty")
		if err != nil {
			t.Fatal(err)
		}
		defer directory.Close()
		if entries, err := directory.Next(8); err != io.EOF {
			t.Errorf("%s: an empty directory: %v, %v", name, entries, err)
		}
		if _, err := directory.Next(0); err == nil || err == io.EOF {
			t.Errorf("%s: a read of no names: %v", name, err)
		}
	})
}

// One lock a store, let go by its closer, and the disk's room.
func TestStorageBackendDiskLockAndRoom(t *testing.T) {
	eachStorageFs(t, func(t *testing.T, name string, storageFs sidecar.StorageFs, root sidecar.StorageRoot) {
		lock, err := root.Lock("lock")
		if err != nil {
			t.Fatal(err)
		}
		again, err := storageFs.OpenStorageRoot(storageTestDirectory)
		if err != nil {
			t.Fatal(err)
		}
		defer again.Close()
		if _, err := again.Lock("lock"); !errors.Is(err, sidecar.ErrStorageHeld) {
			t.Errorf("%s: a second lock: %v", name, err)
		}
		if err := lock.Close(); err != nil {
			t.Fatal(err)
		}
		lock, err = again.Lock("lock")
		if err != nil {
			t.Fatalf("%s: a lock that was let go: %v", name, err)
		}
		if err := lock.Close(); err != nil {
			t.Error(err)
		}
		space, err := root.DiskSpace()
		if err != nil || space.ByteCount <= 0 || space.FreeByteCount <= 0 || space.ByteCount < space.FreeByteCount {
			t.Errorf("%s: room %+v, %v", name, space, err)
		}
	})
}

// No name and no link leads out of a store, and a store's directory is one name of its own.
func TestStorageBackendDiskKeepsToItsStore(t *testing.T) {
	eachStorageFs(t, func(t *testing.T, name string, storageFs sidecar.StorageFs, root sidecar.StorageRoot) {
		for _, directory := range []string{"", ".", "..", "a/b", "../a", "/a"} {
			if _, err := storageFs.OpenStorageRoot(directory); err == nil {
				t.Errorf("%s: a store opened at %q", name, directory)
			}
		}
	})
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
