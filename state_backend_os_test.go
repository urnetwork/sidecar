//go:build !js

package sidecar

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// A backend over a new directory, which it names too.
func newTestOsBackend(t *testing.T) (SidecarStoreBackend, string) {
	t.Helper()
	directory := filepath.Join(t.TempDir(), "state")
	backend, err := NewSidecarOsBackend(directory)
	if err != nil {
		t.Fatal(err)
	}
	return backend, directory
}

func TestOsBackendRoundTrip(t *testing.T) {
	backend, directory := newTestOsBackend(t)
	putBackendFile(t, backend, "net/a/b/file", []byte("synthetic"))
	if content := readBackend(t, backend, "net/a/b/file"); string(content) != "synthetic" {
		t.Errorf("content %q", content)
	}
	if _, err := os.Stat(filepath.Join(directory, "net", "a", "b", "file")); err != nil {
		t.Error(err)
	}
	putBackendFile(t, backend, "net/a/b/file", []byte("replaced"))
	if content := readBackend(t, backend, "net/a/b/file"); string(content) != "replaced" {
		t.Errorf("content %q", content)
	}
	if err := backend.Remove("net/a/b/file"); err != nil {
		t.Fatal(err)
	}
	if _, err := backend.Open("net/a/b/file"); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Errorf("err %v", err)
	}
	if err := backend.Remove("net/a/b/file"); err != nil {
		t.Errorf("removing nothing: %v", err)
	}
}

// Only a file that is not there is absent. A directory where a file should be is a fault.
func TestOsBackendTellsAbsentFromAFault(t *testing.T) {
	backend, directory := newTestOsBackend(t)
	if _, err := backend.Open("nothing"); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Errorf("err %v", err)
	}
	if err := os.Mkdir(filepath.Join(directory, "unlock.wrap"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := readBackendFile(backend, "unlock.wrap", 1024)
	if !errors.Is(err, ErrSidecarStoreFailed) || errors.Is(err, ErrSidecarStoreAbsent) {
		t.Errorf("err %v", err)
	}
}

// An error carries the cause and no path (I-13).
func TestOsBackendErrorsCarryNoPath(t *testing.T) {
	backend, directory := newTestOsBackend(t)
	if err := os.Mkdir(filepath.Join(directory, "secretname"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := readBackendFile(backend, "secretname", 1024)
	if err == nil {
		t.Fatal("read a directory")
	}
	if strings.Contains(err.Error(), "secretname") {
		t.Errorf("err %v", err)
	}
}

func TestOsBackendKeepsItsFilesToTheUser(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("windows has no mode bits to read")
	}
	backend, directory := newTestOsBackend(t)
	putBackendFile(t, backend, "net/a/file", []byte("synthetic"))
	for path, want := range map[string]os.FileMode{
		directory:                                    0o700,
		filepath.Join(directory, "net"):              0o700,
		filepath.Join(directory, "net", "a"):         0o700,
		filepath.Join(directory, "net", "a", "file"): 0o600,
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if mode := info.Mode().Perm(); mode != want {
			t.Errorf("%s: mode %o", path, mode)
		}
	}
}

// A temp file shows at no path and in no listing, and a sweep takes what a kill left.
func TestOsBackendKeepsTempFilesOutOfSight(t *testing.T) {
	backend, directory := newTestOsBackend(t)
	putBackendFile(t, backend, "file", []byte("synthetic"))
	left, err := backend.CreateTemp()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := left.Write([]byte("left by a kill")); err != nil {
		t.Fatal(err)
	}
	// a killed writer holds its file no more, and Windows removes none that is held
	if err := left.(*osStoreFile).file.Close(); err != nil {
		t.Fatal(err)
	}
	// a git write's scratch repository is a directory (SidecarInstance.temporaryDirectory)
	scratch := filepath.Join(directory, osBackendTempDirectoryName, "ur-write-at-tip-1", ".git")
	if err := os.MkdirAll(scratch, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(scratch, "HEAD"), []byte("left by a kill"), 0o600); err != nil {
		t.Fatal(err)
	}
	entries, err := backend.List("")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name != "file" {
		t.Errorf("entries %+v", entries)
	}
	if err := backend.RemoveTemp(); err != nil {
		t.Fatal(err)
	}
	remaining, err := os.ReadDir(filepath.Join(directory, osBackendTempDirectoryName))
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 0 {
		t.Errorf("%d temp files remain", len(remaining))
	}
}

func TestOsBackendDiscardDropsTheFile(t *testing.T) {
	backend, directory := newTestOsBackend(t)
	file, err := backend.CreateTemp()
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Discard(); err != nil {
		t.Fatal(err)
	}
	if err := file.Discard(); err != nil {
		t.Errorf("a second discard: %v", err)
	}
	remaining, err := os.ReadDir(filepath.Join(directory, osBackendTempDirectoryName))
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 0 {
		t.Errorf("%d temp files remain", len(remaining))
	}
}

// A renamed file stays: the writer's deferred Discard must not reach it.
func TestOsBackendDiscardAfterRenameKeepsTheFile(t *testing.T) {
	backend, _ := newTestOsBackend(t)
	file, err := backend.CreateTemp()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte("synthetic")); err != nil {
		t.Fatal(err)
	}
	if err := commitBackendFile(backend, file, "file"); err != nil {
		t.Fatal(err)
	}
	if err := file.Discard(); err != nil {
		t.Fatal(err)
	}
	if content := readBackend(t, backend, "file"); string(content) != "synthetic" {
		t.Errorf("content %q", content)
	}
}

func TestOsBackendListsByPrefix(t *testing.T) {
	backend, _ := newTestOsBackend(t)
	for _, path := range []string{"net/a/evs/one", "net/a/evs/two", "net/a/evs2/three", "net/b/evs/four", "sidecar.json"} {
		putBackendFile(t, backend, path, []byte("x"))
	}
	for _, c := range []struct {
		prefix string
		want   []string
	}{
		{prefix: "net/a/evs/", want: []string{"net/a/evs/one", "net/a/evs/two"}},
		{prefix: "net/a/evs", want: []string{"net/a/evs/one", "net/a/evs/two", "net/a/evs2/three"}},
		{prefix: "net/a/evs/o", want: []string{"net/a/evs/one"}},
		{prefix: "net/c/", want: []string{}},
		{prefix: "nothing", want: []string{}},
		{prefix: "", want: []string{"net/a/evs/one", "net/a/evs/two", "net/a/evs2/three", "net/b/evs/four", "sidecar.json"}},
	} {
		entries, err := backend.List(c.prefix)
		if err != nil {
			t.Fatal(err)
		}
		names := []string{}
		for _, entry := range entries {
			names = append(names, entry.Name)
			if entry.ByteCount != 1 {
				t.Errorf("%s: %d bytes", entry.Name, entry.ByteCount)
			}
		}
		if !slices.Equal(names, c.want) {
			t.Errorf("%q: names %v", c.prefix, names)
		}
	}
}

// The layers above build clean paths, and this holds if one ever does not.
func TestOsBackendRefusesAPathOutOfItsDirectory(t *testing.T) {
	backend, _ := newTestOsBackend(t)
	for _, path := range []string{"../file", "a/../../file", "/etc/hosts", ""} {
		if _, err := backend.Open(path); !errors.Is(err, ErrSidecarStoreName) {
			t.Errorf("Open(%q): %v", path, err)
		}
		if err := backend.Remove(path); !errors.Is(err, ErrSidecarStoreName) {
			t.Errorf("Remove(%q): %v", path, err)
		}
	}
	file, err := backend.CreateTemp()
	if err != nil {
		t.Fatal(err)
	}
	defer file.Discard()
	if err := file.Rename("../file"); !errors.Is(err, ErrSidecarStoreName) {
		t.Errorf("Rename: %v", err)
	}
}

// Every level of a new state tree is made, down from the first that exists.
func TestOsBackendMakesItsTree(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "a", "b", "state")
	backend, err := NewSidecarOsBackend(directory)
	if err != nil {
		t.Fatal(err)
	}
	putBackendFile(t, backend, "net/a/b/c/file", []byte("synthetic"))
	if content := readBackend(t, backend, "net/a/b/c/file"); string(content) != "synthetic" {
		t.Errorf("content %q", content)
	}
}

// Initialization can be interrupted while making an ancestor of the state root. A fresh backend
// must sync the visible ancestor before continuing to create the state directory.
func TestOsBackendInitializationRetriesVisibleAncestor(t *testing.T) {
	base := t.TempDir()
	ancestor := filepath.Join(base, "ancestor")
	directory := filepath.Join(ancestor, "state")
	failedSync := storeFault(errors.New("synthetic parent sync failure"))
	var syncedDirectories []string
	rejectSync := true
	directorySync := func(path string) error {
		syncedDirectories = append(syncedDirectories, path)
		if path == base && rejectSync {
			return failedSync
		}
		return syncOsDirectory(path)
	}
	if _, err := newSidecarOsBackend(directory, directorySync); !errors.Is(err, failedSync) {
		t.Fatalf("first initialization returned %v, want the parent sync failure", err)
	}
	if _, err := os.Stat(ancestor); err != nil {
		t.Fatalf("initialization did not leave the created ancestor visible, got %v", err)
	}
	if _, err := newSidecarOsBackend(directory, directorySync); !errors.Is(err, failedSync) {
		t.Fatalf("retry returned %v before a successful parent sync", err)
	}
	if _, err := os.Stat(directory); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("retry published the state root before a successful parent sync, stat returned %v", err)
	}

	rejectSync = false
	syncedDirectories = nil
	if _, err := newSidecarOsBackend(directory, directorySync); err != nil {
		t.Fatal(err)
	}
	want := []string{base, ancestor, directory}
	if !slices.Equal(syncedDirectories, want) {
		t.Errorf("initialization synced %v, want %v", syncedDirectories, want)
	}
}

// A host can provision a state root whose parent permits traversal but cannot be opened by the backend.
func TestOsBackendInitializesBelowHostAnchor(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows uses its own directory access permissions")
	}
	parent := filepath.Join(t.TempDir(), "host")
	directory := filepath.Join(parent, "state")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0o100); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(parent, 0o700); err != nil {
			t.Error(err)
		}
	})
	if err := probeOsDirectory(parent); !errors.Is(err, fs.ErrPermission) {
		t.Skipf("this host allows opening a search-only directory, got %v", err)
	}
	if _, err := NewSidecarOsBackend(directory); err != nil {
		t.Fatal(err)
	}
}

// A removal from a directory that was never made removes nothing, and its directory sync, which a sealed removal makes
// after it, answers nil as Remove does: the Community feed drops the rows file of every entry it read, and only a
// base's entry wrote one (ForwarderCommunity.dropEntriesWithLock). A directory that is there still syncs.
func TestOsBackendSyncsNoDirectoryThatIsNotThere(t *testing.T) {
	backend, directory := newTestOsBackend(t)
	if err := backend.Remove("net/a/never/file"); err != nil {
		t.Fatalf("removing a file from a directory that is not there: %v", err)
	}
	if err := backend.SyncDirectory("net/a/never/file"); err != nil {
		t.Fatalf("syncing a directory that is not there: %v", err)
	}
	if err := writeBackendFile(backend, "net/a/kept/file", []byte("synthetic")); err != nil {
		t.Fatal(err)
	}
	failedSync := storeFault(errors.New("synthetic directory sync failure"))
	backend.(*osStoreBackend).directorySync = func(string) error {
		return failedSync
	}
	if err := backend.SyncDirectory("net/a/kept/file"); !errors.Is(err, failedSync) {
		t.Fatalf("a failed sync of a directory that is there answered %v", err)
	}
	if _, err := os.Stat(filepath.Join(directory, "net", "a", "never")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the sync made the directory: %v", err)
	}
}

// A failed parent sync leaves the file unpublished. The next write must sync that parent before
// publishing anything below the directory the failed write created.
func TestOsBackendRetriesDurableDirectorySync(t *testing.T) {
	backend, directory := newTestOsBackend(t)
	netDirectory := filepath.Join(directory, "net")
	networkDirectory := filepath.Join(netDirectory, "a")
	nestedDirectory := filepath.Join(networkDirectory, "b")
	failedSync := storeFault(errors.New("synthetic parent sync failure"))
	var syncedDirectories []string
	rejectSync := true
	backend.(*osStoreBackend).directorySync = func(directory string) error {
		syncedDirectories = append(syncedDirectories, directory)
		if directory == netDirectory && rejectSync {
			return failedSync
		}
		return syncOsDirectory(directory)
	}

	name := "net/a/b/file"
	content := []byte("synthetic")
	if err := writeBackendFile(backend, name, content); !errors.Is(err, failedSync) {
		t.Fatalf("first write returned %v, want the parent sync failure", err)
	}
	if _, err := readBackendFile(backend, name, len(content)); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Fatalf("opening the file after the failed sync returned %v, want absent", err)
	}
	if entries, err := os.ReadDir(filepath.Join(directory, osBackendTempDirectoryName)); err != nil || len(entries) != 0 {
		t.Fatalf("the failed write left temp entries %v, error %v", entries, err)
	}

	rejectSync = false
	syncedDirectories = nil
	putBackendFile(t, backend, name, content)
	if got := readBackend(t, backend, name); string(got) != string(content) {
		t.Fatalf("retried write read back %q, want %q", got, content)
	}
	want := []string{netDirectory, networkDirectory, nestedDirectory}
	if !slices.Equal(syncedDirectories, want) {
		t.Errorf("retry synced %v, want %v", syncedDirectories, want)
	}
}

// A scratch write can use a visible ancestor without syncing it. A durable write after reopening
// must still sync that ancestor and each directory below it before its file is durable.
func TestOsBackendRevalidatesDurableParentsAfterReopening(t *testing.T) {
	backend, directory := newTestOsBackend(t)
	netDirectory := filepath.Join(directory, "net")
	networkDirectory := filepath.Join(netDirectory, "a")
	durableDirectory := filepath.Join(networkDirectory, "durable")
	failedSync := storeFault(errors.New("synthetic parent sync failure"))
	backend.(*osStoreBackend).directorySync = func(path string) error {
		if path == netDirectory {
			return failedSync
		}
		return syncOsDirectory(path)
	}
	durableName := "net/a/durable/file"
	content := []byte("synthetic")
	if err := writeBackendFile(backend, durableName, content); !errors.Is(err, failedSync) {
		t.Fatalf("first write returned %v, want the parent sync failure", err)
	}

	reopened, err := NewSidecarOsBackend(directory)
	if err != nil {
		t.Fatal(err)
	}
	var syncedDirectories []string
	reopened.(*osStoreBackend).directorySync = func(path string) error {
		syncedDirectories = append(syncedDirectories, path)
		return syncOsDirectory(path)
	}
	scratchName := "net/a/" + networkScratchPath("spill/chunk")
	putOsBackendScratchFile(t, reopened, scratchName, content)
	if len(syncedDirectories) != 0 {
		t.Fatalf("scratch write synced %v, want no syncs", syncedDirectories)
	}
	putBackendFile(t, reopened, durableName, content)
	want := []string{directory, netDirectory, networkDirectory, durableDirectory}
	if !slices.Equal(syncedDirectories, want) {
		t.Errorf("reopened durable write synced %v, want %v", syncedDirectories, want)
	}
	if got := readBackend(t, reopened, durableName); string(got) != string(content) {
		t.Errorf("reopened durable write read back %q, want %q", got, content)
	}
}

// A scratch write can create a shared directory. Its parent sync publishes that directory's entry,
// and a later durable write still has to sync the entry for an unverified ancestor above it.
func TestOsBackendScratchCreationDoesNotCertifyDurableAncestors(t *testing.T) {
	backend, directory := newTestOsBackend(t)
	netDirectory := filepath.Join(directory, "net")
	failedSync := storeFault(errors.New("synthetic parent sync failure"))
	rejectSync := true
	var syncedDirectories []string
	backend.(*osStoreBackend).directorySync = func(path string) error {
		syncedDirectories = append(syncedDirectories, path)
		if path == directory && rejectSync {
			return failedSync
		}
		return syncOsDirectory(path)
	}
	durableName := "net/a/file"
	content := []byte("synthetic")
	if err := writeBackendFile(backend, durableName, content); !errors.Is(err, failedSync) {
		t.Fatalf("first durable write returned %v, want the parent sync failure", err)
	}
	syncedDirectories = nil
	putOsBackendScratchFile(t, backend, "net/a/"+networkScratchPath("spill/chunk"), content)
	if want := []string{netDirectory}; !slices.Equal(syncedDirectories, want) {
		t.Errorf("scratch creation synced %v, want just the new shared directory's parent %v", syncedDirectories, want)
	}
	if err := writeBackendFile(backend, durableName, content); !errors.Is(err, failedSync) {
		t.Fatalf("durable retry after the scratch write returned %v before a successful ancestor sync", err)
	}
	rejectSync = false
	putBackendFile(t, backend, durableName, content)
}

// Commits a file through the scratch rename path.
func putOsBackendScratchFile(t *testing.T, backend SidecarStoreBackend, name string, content []byte) {
	t.Helper()
	file, err := backend.CreateTemp()
	if err != nil {
		t.Fatal(err)
	}
	defer file.Discard()
	if _, err := file.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := commitScratchBackendFile(file, name); err != nil {
		t.Fatal(err)
	}
}

// A second backend sees a directory before the creator's sync returns. It needs its own successful
// sync before publishing a file under that directory, which the creator's later failure must leave in place.
func TestOsBackendConcurrentWritersRequireDirectorySync(t *testing.T) {
	first, directory := newTestOsBackend(t)
	second, err := NewSidecarOsBackend(directory)
	if err != nil {
		t.Fatal(err)
	}
	firstSync := make(chan struct{})
	release := make(chan struct{})
	releaseFirst := sync.OnceFunc(func() { close(release) })
	firstDone := make(chan struct{})
	failedSync := storeFault(errors.New("synthetic parent sync failure"))
	first.(*osStoreBackend).directorySync = func(path string) error {
		if path == directory {
			close(firstSync)
			<-release
			return failedSync
		}
		return syncOsDirectory(path)
	}
	var firstErr error
	go func() {
		defer close(firstDone)
		firstErr = writeBackendFile(first, "shared/first", []byte("first"))
	}()
	defer func() {
		releaseFirst()
		<-firstDone
	}()
	select {
	case <-firstSync:
	case <-firstDone:
		t.Fatalf("first write ended with %v before reaching the parent sync", firstErr)
	}
	if osStoreDirectoryNamespace.stateLock.TryLock() {
		osStoreDirectoryNamespace.stateLock.Unlock()
		t.Error("the staged rename did not hold the directory namespace")
	}

	rejectSync := true
	second.(*osStoreBackend).directorySync = func(path string) error {
		if path == directory && rejectSync {
			return failedSync
		}
		return syncOsDirectory(path)
	}
	secondName := "shared/second"
	content := []byte("second")
	if err := writeBackendFile(second, secondName, content); !errors.Is(err, failedSync) {
		t.Errorf("second writer returned %v before a successful parent sync", err)
	}
	if _, err := readBackendFile(second, secondName, len(content)); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Errorf("second writer published the file before a successful parent sync, read returned %v", err)
	}
	rejectSync = false
	putBackendFile(t, second, secondName, content)
	releaseFirst()
	<-firstDone
	if !errors.Is(firstErr, failedSync) {
		t.Errorf("first writer returned %v, want the parent sync failure", firstErr)
	}
	if got := readBackend(t, second, secondName); string(got) != string(content) {
		t.Errorf("the second writer's file reads %q, want %q", got, content)
	}
}

// Appending to an existing file verifies its directory entries when a backend reopens the state.
func TestOsBackendRevalidatesExistingAppenders(t *testing.T) {
	backend, directory := newTestOsBackend(t)
	name := "net/a/records"
	putBackendFile(t, backend, name, []byte("synthetic"))
	reopened, err := NewSidecarOsBackend(directory)
	if err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(directory, "net")
	failedSync := storeFault(errors.New("synthetic parent sync failure"))
	rejectSync := true
	reopened.(*osStoreBackend).directorySync = func(path string) error {
		if path == parent && rejectSync {
			if osStoreDirectoryNamespace.stateLock.TryLock() {
				osStoreDirectoryNamespace.stateLock.Unlock()
				t.Error("the staged appender did not hold the directory namespace")
			}
			return failedSync
		}
		return syncOsDirectory(path)
	}
	if file, created, err := reopened.OpenAppend(name); file != nil || created || !errors.Is(err, failedSync) {
		if file != nil {
			file.Close()
		}
		t.Fatalf("existing appender opened with file %t, created %t, error %v, want the parent sync failure", file != nil, created, err)
	}
	rejectSync = false
	file, created, err := reopened.OpenAppend(name)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if created {
		t.Error("retry reported its existing appender as newly created")
	}
}

// A long-lived spool retains one verified directory chain. Returning to an older directory
// verifies its entry again.
func TestOsBackendRetainsOnlyOneSyncedDirectoryChain(t *testing.T) {
	backend, directory := newTestOsBackend(t)
	content := []byte("synthetic")
	directoryCount := 32
	for index := range directoryCount {
		name := "spool/" + strconv.Itoa(index) + "/item"
		putBackendFile(t, backend, name, content)
		if err := backend.Remove(name); err != nil {
			t.Fatal(err)
		}
	}
	medium := backend.(*osStoreBackend)
	var retained []string
	for current := medium.syncedDirectory.Load(); current != nil; current = current.parent {
		retained = append(retained, current.path)
	}
	spool := filepath.Join(directory, "spool")
	lastDirectory := filepath.Join(spool, strconv.Itoa(directoryCount-1))
	if want := []string{lastDirectory, spool}; !slices.Equal(retained, want) {
		t.Fatalf("retained directory chain %v, want %v", retained, want)
	}

	var synced []string
	medium.directorySync = func(path string) error {
		synced = append(synced, path)
		return syncOsDirectory(path)
	}
	putBackendFile(t, backend, "spool/0/item", content)
	if want := []string{spool, filepath.Join(spool, "0")}; !slices.Equal(synced, want) {
		t.Errorf("write to the evicted directory synced %v, want %v", synced, want)
	}
}

// Another backend can remove an empty directory. Even a matching inode does not carry the old
// proof into the new entry, which must be synced before the first backend can write there again.
func TestOsBackendInvalidatesProofAfterDirectoryReplacement(t *testing.T) {
	first, directory := newTestOsBackend(t)
	name := "spool/message/item"
	content := []byte("synthetic")
	putBackendFile(t, first, name, content)
	medium := first.(*osStoreBackend)
	staleProof := *medium.syncedDirectory.Load()

	second, err := NewSidecarOsBackend(directory)
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Remove(name); err != nil {
		t.Fatal(err)
	}
	if err := second.Remove("spool/message"); err != nil {
		t.Fatalf("removing an empty directory returned %v", err)
	}
	if _, err := os.Stat(staleProof.path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the old directory remains, stat returned %v", err)
	}
	failedSync := storeFault(errors.New("synthetic parent sync failure"))
	parent := filepath.Dir(staleProof.path)
	rejectSync := true
	directorySync := func(path string) error {
		if path == parent && rejectSync {
			return failedSync
		}
		return syncOsDirectory(path)
	}
	second.(*osStoreBackend).directorySync = directorySync
	if err := writeBackendFile(second, name, content); !errors.Is(err, failedSync) {
		t.Fatalf("recreating the directory returned %v, want the parent sync failure", err)
	}
	// Simulate inode reuse without depending on when this filesystem recycles inodes.
	staleProof.info, err = os.Stat(staleProof.path)
	if err != nil {
		t.Fatal(err)
	}
	medium.syncedDirectory.Store(&staleProof)
	medium.directorySync = directorySync
	if err := writeBackendFile(first, name, content); !errors.Is(err, failedSync) {
		t.Fatalf("write after replacing the directory returned %v, want the parent sync failure", err)
	}
	if _, err := readBackendFile(first, name, len(content)); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Fatalf("failed retry published the file, read returned %v", err)
	}
	rejectSync = false
	putBackendFile(t, first, name, content)
}

// A file where a directory has to go is a fault, reported as one.
func TestOsBackendReportsAFileInTheWay(t *testing.T) {
	backend, _ := newTestOsBackend(t)
	putBackendFile(t, backend, "net", []byte("in the way"))
	err := writeBackendFile(backend, "net/a/file", []byte("synthetic"))
	if !errors.Is(err, ErrSidecarStoreFailed) {
		t.Errorf("err %v", err)
	}
}

func TestOsBackendWantsAnAbsoluteDirectory(t *testing.T) {
	if _, err := NewSidecarOsBackend("relative"); err == nil {
		t.Error("a relative state directory was taken")
	}
}

// A missing local volume leaves the walk with no existing ancestor.
func TestOsBackendStopsAtMissingVolume(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows only")
	}
	root := `\\?\Volume{00000000-0000-0000-0000-000000000000}\`
	if filepath.Dir(root) != root {
		t.Skip("this host does not recognize the volume root syntax")
	}
	if _, err := os.Stat(root); !errors.Is(err, fs.ErrNotExist) {
		t.Skipf("the volume does not report an absent root, stat returned %v", err)
	}
	if _, err := NewSidecarOsBackend(filepath.Join(root, "state")); !errors.Is(err, ErrSidecarStoreFailed) {
		t.Fatalf("initializing on an absent volume returned %v, want a store failure", err)
	}
}

// The whole path on real files: a first run, an enrollment, a restart, a rotation and a restart.
func TestAnInstanceOnRealFiles(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "state")
	keyStore := newFakeKeyStore()
	backend, err := NewSidecarOsBackend(directory)
	if err != nil {
		t.Fatal(err)
	}
	instance := newInstanceOn(t, backend, keyStore)
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	content := sealTestPlaintext(2*sealChunkByteCount + 3)
	writeStoreFile(t, storeOf(t, instance, testNetworkId, "evs"), "repo/file", content)
	instance.Close()

	reopenedBackend, err := NewSidecarOsBackend(directory)
	if err != nil {
		t.Fatal(err)
	}
	reopened := newInstanceOn(t, reopenedBackend, keyStore)
	if err := reopened.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	store := storeOf(t, reopened, testNetworkId, "evs")
	requireStoreFile(t, store, "repo/file", content)
	if err := reopened.RotateKeychain(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	requireRotationFinished(t, reopened, reopenedBackend, testNetworkId)
	requireStoreFile(t, store, "repo/file", content)
	reader, err := store.Open("repo/file")
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if _, err := io.Copy(io.Discard, reader); err != nil {
		t.Fatal(err)
	}
}

// A kill's temp file does not outlive the next opening.
func TestOpeningAnInstanceSweepsTempFiles(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "state")
	backend, err := NewSidecarOsBackend(directory)
	if err != nil {
		t.Fatal(err)
	}
	left, err := backend.CreateTemp()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := left.Write([]byte("left by a kill")); err != nil {
		t.Fatal(err)
	}
	// a kill closes what was open
	if err := left.(*osStoreFile).file.Close(); err != nil {
		t.Fatal(err)
	}
	newInstanceOn(t, backend, newFakeKeyStore())
	remaining, err := os.ReadDir(filepath.Join(directory, osBackendTempDirectoryName))
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 0 {
		t.Errorf("%d temp files remain", len(remaining))
	}
}

// Stable where one exists, and a sandbox with none reads as none.
func TestMachineIdIsStable(t *testing.T) {
	first := SidecarMachineId()
	second := SidecarMachineId()
	if string(first) != string(second) {
		t.Error("two reads differ")
	}
}
