// The conformance suite for the root's StorageFs (storage_fs.go; §11.13.1's backend row, D-EVS-72): what a disk under a
// local store promises, run the same on this system's disk, on sidecartest's FakeFs and, in the page Worker's own
// tests, on the browser's origin private file system (§18.8's Islands row, D-SDK-36), so that every disk a store opens
// on behaves as one (D-TEST-2).
//
// Each check opens stores of its own on the disk it is given. What only one kind of disk has, a link or a mode, is
// tested beside that disk.

package storagefssuite

import (
	"errors"
	"io"
	"io/fs"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Runs every check on a disk of its own from newFs.
func Run(t *testing.T, newFs func() sidecar.StorageFs) {
	t.Helper()
	checkNames(t, openRoot(t, newFs()))
	checkRenames(t, openRoot(t, newFs()))
	checkOpenFilesOutliveTheirNames(t, openRoot(t, newFs()))
	checkLists(t, openRoot(t, newFs()))
	checkLockAndRoom(t, newFs())
	checkRootNames(t, newFs())
}

// The store directory every check uses.
const rootDirectory = "network"

func openRoot(t *testing.T, storageFs sidecar.StorageFs) sidecar.StorageRoot {
	t.Helper()
	root, err := storageFs.OpenStorageRoot(rootDirectory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	})
	return root
}

// Writes a new file whole.
func WriteFile(t *testing.T, root sidecar.StorageRoot, name string, content string) {
	t.Helper()
	file, err := root.CreateFile(name)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if _, err := file.WriteAt([]byte(content), 0); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if err := errors.Join(file.Sync(), file.Close()); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

// A file's bytes as its name gives them now.
func ReadFile(t *testing.T, root sidecar.StorageRoot, name string) string {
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
func checkNames(t *testing.T, root sidecar.StorageRoot) {
	t.Helper()
	WriteFile(t, root, "file", "content")
	if err := root.MakeDirectory("directory"); err != nil {
		t.Fatal(err)
	}
	WriteFile(t, root, "directory/inner", "inner")

	for _, missing := range []string{"none", "directory/none", "none/none", "file/under"} {
		_, lstatErr := root.Lstat(missing)
		_, openErr := root.OpenFile(missing)
		_, directoryErr := root.OpenDirectory(missing)
		for what, err := range map[string]error{
			"lstat": lstatErr, "open": openErr, "directory": directoryErr, "remove": root.Remove(missing),
			"remove directory": root.RemoveDirectory(missing), "sync": root.SyncDirectory(missing),
		} {
			if !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("%s of %s: %v", what, missing, err)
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
			t.Errorf("%s: %v", what, err)
		}
	}
	if _, err := root.CreateFile("none/file"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("create under no directory: %v", err)
	}
	if err := root.Rename("none", "other"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("rename of none: %v", err)
	}
	if err := root.Rename("file", "none/file"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("rename to no directory: %v", err)
	}
	for what, err := range map[string]error{
		"a directory as a file": root.Remove("directory"), "a file as a directory": root.RemoveDirectory("file"),
		"a directory that holds one": root.RemoveDirectory("directory"), "a file over a directory": root.Rename("file", "directory"),
	} {
		if err == nil {
			t.Errorf("%s went through", what)
		}
	}
	info, err := root.Lstat("file")
	if err != nil || info.Kind != sidecar.StorageFileRegular || info.ByteCount != 7 {
		t.Errorf("lstat of a file: %+v, %v", info, err)
	}
	if info, err := root.Lstat("directory"); err != nil || info.Kind != sidecar.StorageFileDirectory {
		t.Errorf("lstat of a directory: %+v, %v", info, err)
	}
	if file, err := root.OpenFile("directory"); err == nil {
		// a directory may open too, and says what it is
		if info, err := file.Info(); err != nil || info.Kind != sidecar.StorageFileDirectory {
			t.Errorf("a directory open as a file: %+v, %v", info, err)
		}
		file.Close()
	}
	if err := errors.Join(root.Remove("directory/inner"), root.SyncDirectory("directory"), root.RemoveDirectory("directory"), root.SyncDirectory(".")); err != nil {
		t.Errorf("removed in turn: %v", err)
	}
	if _, err := root.CreateFile("directory/late"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("create under a directory that was removed: %v", err)
	}
	if got := ReadFile(t, root, "file"); got != "content" {
		t.Errorf("the file holds %q", got)
	}
}

// A rename takes a file's place at once, and whoever has either file open goes on with it.
func checkRenames(t *testing.T, root sidecar.StorageRoot) {
	t.Helper()
	if err := root.MakeDirectory("d"); err != nil {
		t.Fatal(err)
	}
	WriteFile(t, root, "new", "the new file")
	WriteFile(t, root, "d/old", "the old file")
	old, err := root.OpenFile("d/old")
	if err != nil {
		t.Fatal(err)
	}
	if err := root.Rename("new", "d/old"); err != nil {
		t.Fatalf("over an open file: %v", err)
	}
	if got := ReadFile(t, root, "d/old"); got != "the new file" {
		t.Errorf("the name holds %q", got)
	}
	if _, err := root.Lstat("new"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the old name: %v", err)
	}
	if err := root.Remove("d/old"); err != nil {
		t.Fatal(err)
	}
	checkOpenContent(t, old, "the old file")
	if err := old.Close(); err != nil {
		t.Error(err)
	}
}

// Reads an open file past its end.
func checkOpenContent(t *testing.T, file sidecar.StorageFile, want string) {
	t.Helper()
	content := make([]byte, 64)
	count, err := file.ReadAt(content, 0)
	if err != io.EOF || string(content[:count]) != want {
		t.Errorf("the open file holds %q, %v, want %q", content[:count], err, want)
	}
	if info, err := file.Info(); err != nil || info.ByteCount != int64(len(want)) {
		t.Errorf("the open file says %+v, %v, want %d bytes", info, err, len(want))
	}
}

// Files open while their names go: two readers of one file through its move, its replacement and its removal, a file
// opened again under the name meanwhile, and the names free for others at once.
func checkOpenFilesOutliveTheirNames(t *testing.T, root sidecar.StorageRoot) {
	t.Helper()
	if err := root.MakeDirectory("d"); err != nil {
		t.Fatal(err)
	}
	WriteFile(t, root, "a", "first")
	readers := []sidecar.StorageFile{}
	for range 2 {
		reader, err := root.OpenFile("a")
		if err != nil {
			t.Fatal(err)
		}
		readers = append(readers, reader)
	}
	// moved, as an export's hold moves an object it keeps
	if err := root.Rename("a", "d/a"); err != nil {
		t.Fatalf("an open file moved: %v", err)
	}
	checkOpenContent(t, readers[0], "first")
	if got := ReadFile(t, root, "d/a"); got != "first" {
		t.Errorf("the moved file holds %q", got)
	}
	WriteFile(t, root, "a", "second")
	// replaced, with a reader of what replaced it
	if err := root.Rename("a", "d/a"); err != nil {
		t.Fatalf("over an open file: %v", err)
	}
	later, err := root.OpenFile("d/a")
	if err != nil {
		t.Fatal(err)
	}
	checkOpenContent(t, readers[0], "first")
	checkOpenContent(t, later, "second")
	if err := readers[0].Close(); err != nil {
		t.Error(err)
	}
	checkOpenContent(t, readers[1], "first")
	// removed, its directory with it
	if err := errors.Join(root.Remove("d/a"), root.RemoveDirectory("d")); err != nil {
		t.Fatalf("an open file removed: %v", err)
	}
	if _, err := root.Lstat("d/a"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the removed name: %v", err)
	}
	checkOpenContent(t, later, "second")
	checkOpenContent(t, readers[1], "first")
	if err := errors.Join(later.Close(), readers[1].Close()); err != nil {
		t.Error(err)
	}
	directory, err := root.OpenDirectory(".")
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	if entries, err := directory.Next(8); err != io.EOF {
		t.Errorf("left in the store: %+v, %v", entries, err)
	}
}

// Every name once, whatever each read asks for.
func checkLists(t *testing.T, root sidecar.StorageRoot) {
	t.Helper()
	if err := errors.Join(root.MakeDirectory("d"), root.MakeDirectory("d/sub"), root.MakeDirectory("empty")); err != nil {
		t.Fatal(err)
	}
	want := []string{"sub/"}
	for _, file := range []string{"a", "b", "c", "e"} {
		WriteFile(t, root, "d/"+file, file)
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
				t.Fatalf("%d names of %d, %v", len(entries), count, err)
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
			t.Errorf("%q, want %q", got, want)
		}
	}
	directory, err := root.OpenDirectory("empty")
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	if entries, err := directory.Next(8); err != io.EOF {
		t.Errorf("an empty directory: %v, %v", entries, err)
	}
	if _, err := directory.Next(0); err == nil || err == io.EOF {
		t.Errorf("a read of no names: %v", err)
	}
}

// One lock a store, let go by its closer, and the disk's room.
func checkLockAndRoom(t *testing.T, storageFs sidecar.StorageFs) {
	t.Helper()
	root, again := openRoot(t, storageFs), openRoot(t, storageFs)
	lock, err := root.Lock("lock")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := again.Lock("lock"); !errors.Is(err, sidecar.ErrStorageHeld) {
		t.Errorf("a second lock: %v", err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	lock, err = again.Lock("lock")
	if err != nil {
		t.Fatalf("a lock that was let go: %v", err)
	}
	if err := lock.Close(); err != nil {
		t.Error(err)
	}
	space, err := root.DiskSpace()
	if err != nil || space.ByteCount <= 0 || space.FreeByteCount <= 0 || space.ByteCount < space.FreeByteCount {
		t.Errorf("room %+v, %v", space, err)
	}
}

// A store's directory is one name of its own.
func checkRootNames(t *testing.T, storageFs sidecar.StorageFs) {
	t.Helper()
	for _, directory := range []string{"", ".", "..", "a/b", "../a", "/a"} {
		if _, err := storageFs.OpenStorageRoot(directory); err == nil {
			t.Errorf("a store opened at %q", directory)
		}
	}
}
