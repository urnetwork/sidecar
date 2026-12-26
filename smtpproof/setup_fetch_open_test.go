//go:build sidecar_testhooks && (darwin || linux)

// The partial file of a key set's fetch at its rename (setup_fetch.go), looked for among this process's open files, since
// only Windows refuses to move one that is open.

package smtpproof

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"

	"github.com/urnetwork/sidecar"
)

// How many descriptors of this process are open on the file at path.
func testOpenCount(path string) (int, error) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	want := info.Sys().(*syscall.Stat_t)
	entries, err := os.ReadDir("/dev/fd")
	if err != nil {
		return 0, err
	}
	count := 0
	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		if err != nil {
			return 0, err
		}
		var stat syscall.Stat_t
		// the folder's own descriptor is gone by now, and any other may go meanwhile
		if syscall.Fstat(fd, &stat) == nil && stat.Dev == want.Dev && stat.Ino == want.Ino {
			count += 1
		}
	}
	return count, nil
}

// A fetched file is closed before it gets its name. It was still open, so on Windows no key file was ever taken.
func TestAFetchedFileIsClosedBeforeItsRename(t *testing.T) {
	keyServer := testStartKeyServer(t)
	content := testFetchContent()
	id, file := testServedFile(t, keyServer, "shape-phase2-0.bin", content)
	path := filepath.Join(t.TempDir(), file.Name)
	partialPath := path + keyFetchPartialSuffix

	// the look does find a file that is open
	probe, err := os.Create(partialPath)
	if err != nil {
		t.Fatal(err)
	}
	if count, err := testOpenCount(partialPath); err != nil || count != 1 {
		t.Fatalf("a file open once is found open %d times, %v", count, err)
	}
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}

	renames := 0
	t.Cleanup(func() { sidecar.SetTestHooks(nil) })
	sidecar.SetTestHooks(&sidecar.TestHooks{Barrier: func(name string, key string) {
		if name != "setup_fetch.rename.before" || key != file.Sha256 {
			return
		}
		renames += 1
		if count, err := testOpenCount(partialPath); err != nil || count != 0 {
			t.Errorf("the partial file is open %d times at its rename, %v", count, err)
		}
	}})
	if err := keyServer.fetch(keyServer.settings()).fetchFile(t.Context(), id, file, path); err != nil {
		t.Fatal(err)
	}
	if fetched, err := os.ReadFile(path); err != nil || !bytes.Equal(fetched, content) || renames != 1 {
		t.Fatalf("%d renames brought %d octets, %v", renames, len(fetched), err)
	}
}
