//go:build !sidecar_http && !ios_extension

// The conformance suite for sidecar.StorageFs (storage_fs.go; §22.4): names, renames, listings, the store's lock and the
// disk's room, and names that keep to their store, run on this system's disk and sidecartest.FakeFs by
// storage_fs_ext_test.go and on the browser's origin private file system by sdk's cmd/sidecarwasm (D-SDK-36), so the
// backend runs over one contract whatever holds its files.
//
// Run opens stores of its own on storageFs, one a check, and leaves files in them.

package storagefssuite

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
)

// One check of the contract, on the open store directory of storageFs, name in each failure.
type storageFsCheck func(t testing.TB, name string, storageFs sidecar.StorageFs, directory string, root sidecar.StorageRoot)

// Run for a disk that is there once: every check in a store of its own on storageFs, name in each failure.
func RunNamed(t testing.TB, name string, storageFs sidecar.StorageFs) {
	t.Helper()
	for index, check := range []storageFsCheck{checkNamesOn, checkRenamesOn, checkListsOn, checkLockAndRoomOn} {
		directory := fmt.Sprintf("0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a%02x", index)
		root, err := storageFs.OpenStorageRoot(directory)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		check(t, name, storageFs, directory, root)
		if err := root.Close(); err != nil {
			t.Fatalf("%s: close: %v", name, err)
		}
	}
	for _, directory := range []string{"", ".", "..", "a/b", "../a", "/a"} {
		if _, err := storageFs.OpenStorageRoot(directory); err == nil {
			t.Errorf("%s: a store opened at %q", name, directory)
		}
	}
}

func writeFile(t testing.TB, root sidecar.StorageRoot, name string, content string) {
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

func readFile(t testing.TB, root sidecar.StorageRoot, name string) string {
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
func checkNamesOn(t testing.TB, name string, storageFs sidecar.StorageFs, directory string, root sidecar.StorageRoot) {
	t.Helper()
	writeFile(t, root, "file", "content")
	if err := root.MakeDirectory("directory"); err != nil {
		t.Fatal(err)
	}
	writeFile(t, root, "directory/inner", "inner")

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
	if got := readFile(t, root, "file"); got != "content" {
		t.Errorf("%s: the file holds %q", name, got)
	}
}

// A rename takes a file's place at once, and whoever has either file open goes on with it.
func checkRenamesOn(t testing.TB, name string, storageFs sidecar.StorageFs, directory string, root sidecar.StorageRoot) {
	t.Helper()
	if err := root.MakeDirectory("d"); err != nil {
		t.Fatal(err)
	}
	writeFile(t, root, "new", "the new file")
	writeFile(t, root, "d/old", "the old file")
	old, err := root.OpenFile("d/old")
	if err != nil {
		t.Fatal(err)
	}
	if err := root.Rename("new", "d/old"); err != nil {
		t.Fatalf("%s: over an open file: %v", name, err)
	}
	if got := readFile(t, root, "d/old"); got != "the new file" {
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
}

// Every name once, whatever each read asks for.
func checkListsOn(t testing.TB, name string, storageFs sidecar.StorageFs, directory string, root sidecar.StorageRoot) {
	t.Helper()
	if err := errors.Join(root.MakeDirectory("d"), root.MakeDirectory("d/sub"), root.MakeDirectory("empty")); err != nil {
		t.Fatal(err)
	}
	want := []string{"sub/"}
	for _, file := range []string{"a", "b", "c", "e"} {
		writeFile(t, root, "d/"+file, file)
		want = append(want, file)
	}
	slices.Sort(want)
	for count := 1; count < 8; count += 1 {
		listed, err := root.OpenDirectory("d")
		if err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for {
			entries, err := listed.Next(count)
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
		if err := listed.Close(); err != nil {
			t.Error(err)
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	listed, err := root.OpenDirectory("empty")
	if err != nil {
		t.Fatal(err)
	}
	defer listed.Close()
	if entries, err := listed.Next(8); err != io.EOF {
		t.Errorf("%s: an empty directory: %v, %v", name, entries, err)
	}
	if _, err := listed.Next(0); err == nil || err == io.EOF {
		t.Errorf("%s: a read of no names: %v", name, err)
	}
}

// One lock a store, let go by its closer, and the disk's room.
func checkLockAndRoomOn(t testing.TB, name string, storageFs sidecar.StorageFs, directory string, root sidecar.StorageRoot) {
	t.Helper()
	lock, err := root.Lock("lock")
	if err != nil {
		t.Fatal(err)
	}
	again, err := storageFs.OpenStorageRoot(directory)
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
}
