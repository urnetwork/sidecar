//go:build !js

package evsservice

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// A spool is a file in the directory the host names, and gone as it is closed. A directory that isn't there is an error
// that names it, and an Android host that names none hears so: neither spools anywhere else.
func TestASpoolIsAFileInTheHostsDirectory(t *testing.T) {
	system := t.TempDir()
	t.Setenv("TMPDIR", system)
	own := t.TempDir()
	missing := filepath.Join(own, "none")
	names := func(directory string) []os.DirEntry {
		entries, err := os.ReadDir(directory)
		if err != nil {
			t.Fatal(err)
		}
		return entries
	}
	for _, name := range []string{"android", "linux"} {
		file, err := openSpoolFileOn(name, own)
		if err != nil || len(names(own)) != 1 {
			t.Fatalf("%s: %v, %v", name, names(own), err)
		}
		if err := file.Close(); err != nil || len(names(own)) != 0 {
			t.Fatalf("%s: a closed spool left %v, %v", name, names(own), err)
		}
		var pathErr *fs.PathError
		if _, err := openSpoolFileOn(name, missing); !errors.Is(err, fs.ErrNotExist) || !errors.As(err, &pathErr) || filepath.Dir(pathErr.Path) != missing {
			t.Fatalf("%s: a directory that isn't there: %v", name, err)
		}
	}
	if _, err := openSpoolFileOn("android", ""); !errors.Is(err, ErrSpoolDirectory) {
		t.Fatalf("an Android host without a directory: %v", err)
	}
	if left := names(system); len(left) != 0 {
		t.Fatalf("the system's directory holds %v", left)
	}
}
