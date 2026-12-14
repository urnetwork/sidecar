// A store's scratch twin (state_store.go's scratchStoreOf): its files read back as any do, apart from the store's
// own, which it neither lists nor opens, nor they its; none passes for a durable file; nothing it writes or removes is
// synced; a rotation re-seals it as it does every file; and an instance's start sweeps it, here on the memory backend.
// The OS backend's sync checks, sweep and throughput measurements are in state_store_scratch_os_test.go.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

var errScratchTestSync = storeFault(errors.New("injected sync failure"))

// Counts requests to sync files and directories, and can make those requests fail.
type scratchTestCountingBackend struct {
	SidecarStoreBackend
	fileSyncs      atomic.Int64
	directorySyncs atomic.Int64
	rejectFileSync atomic.Bool
	syncPaths      *scratchTestSyncPaths
}

// Records directory syncs and the syncs of temp files later renamed to known paths.
type scratchTestSyncPaths struct {
	stateLock   sync.Mutex
	files       map[string]int
	directories map[string]int
}

// A temp file whose Sync is counted.
func (self *scratchTestCountingBackend) CreateTemp() (SidecarStoreBackendFile, error) {
	file, err := self.SidecarStoreBackend.CreateTemp()
	if err != nil {
		return nil, err
	}
	return &scratchTestCountingFile{SidecarStoreBackendFile: file, backend: self}, nil
}

// Counts the request before forwarding to the backend.
func (self *scratchTestCountingBackend) SyncDirectory(storePath string) error {
	self.directorySyncs.Add(1)
	if syncPaths := self.syncPaths; syncPaths != nil {
		syncPaths.stateLock.Lock()
		syncPaths.directories[path.Dir(storePath)]++
		syncPaths.stateLock.Unlock()
	}
	return self.SidecarStoreBackend.SyncDirectory(storePath)
}

// A temp file whose Sync is counted.
type scratchTestCountingFile struct {
	SidecarStoreBackendFile
	backend   *scratchTestCountingBackend
	syncCount int
}

// Counts the request before injecting a failure or forwarding to the backend.
func (self *scratchTestCountingFile) Sync() error {
	self.backend.fileSyncs.Add(1)
	self.syncCount++
	if self.backend.rejectFileSync.Load() {
		return errScratchTestSync
	}
	return self.SidecarStoreBackendFile.Sync()
}

// Associates any previous syncs of the temp file with its destination.
func (self *scratchTestCountingFile) Rename(storePath string) error {
	if syncPaths := self.backend.syncPaths; syncPaths != nil && self.syncCount > 0 {
		syncPaths.stateLock.Lock()
		syncPaths.files[storePath] += self.syncCount
		syncPaths.stateLock.Unlock()
	}
	return self.SidecarStoreBackendFile.Rename(storePath)
}

// One enrolled network and its evs store over backend.
func scratchTestEnrolledInstance(t *testing.T, backend SidecarStoreBackend, keyStore SidecarKeyStore) (*SidecarInstance, SidecarStore) {
	t.Helper()
	instance := newInstanceOn(t, backend, keyStore)
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	return instance, storeOf(t, instance, testNetworkId, evsComponentName)
}

// A scratch twin reads back what it wrote, and stands apart from its store: neither opens nor lists the other's files,
// a listing of the network's own directory shows none of the scratch directory's, a store narrowed from it is scratch
// too, and only a sealed store has one.
func TestScratchStoreStandsApartFromItsStore(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	store := storeOf(t, instance, testNetworkId, evsComponentName)
	scratch := scratchStoreOf(store)
	if scratch == store || scratchStoreOf(scratch) != scratch {
		t.Fatal("a sealed store's scratch twin is no store of its own, or has one")
	}
	writeStoreFile(t, scratch, "spill/a-00000000", []byte("scratch bytes"))
	writeStoreFile(t, store, "kept", []byte("durable bytes"))
	requireStoreFile(t, scratch, "spill/a-00000000", []byte("scratch bytes"))
	requireStoreFile(t, store, "kept", []byte("durable bytes"))
	if _, err := store.Open("spill/a-00000000"); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Errorf("the store opened a scratch file: %v", err)
	}
	if _, err := scratch.Open("kept"); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Errorf("the scratch twin opened the store's file: %v", err)
	}
	if entries, err := store.List(""); err != nil || len(entries) != 1 || entries[0].Name != "kept" {
		t.Errorf("the store lists %v: %v", entries, err)
	}
	if entries, err := scratch.List(""); err != nil || len(entries) != 1 || entries[0].Name != "spill/a-00000000" {
		t.Errorf("the scratch twin lists %v: %v", entries, err)
	}
	root, err := instance.Store(&testNetworkId).Directory("", evsComponentName)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := root.List("")
	if err != nil {
		t.Fatal(err)
	}
	listed := false
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name, networkScratchName) {
			t.Errorf("the network's directory lists the scratch file %s", entry.Name)
		}
		listed = listed || entry.Name == evsComponentName+"/kept"
	}
	if !listed {
		t.Errorf("the network's directory lists %v", entries)
	}
	narrowed, err := scratch.Directory("spill", "")
	if err != nil {
		t.Fatal(err)
	}
	requireStoreFile(t, narrowed, "a-00000000", []byte("scratch bytes"))
	if err := scratch.Remove("spill/a-00000000"); err != nil {
		t.Fatal(err)
	}
	if entries, err := scratch.List(""); err != nil || len(entries) != 0 {
		t.Errorf("removed, the scratch twin lists %v: %v", entries, err)
	}
	other := &forwarderSidecarStore{}
	if scratchStoreOf(other) != SidecarStore(other) {
		t.Error("a store with no scratch twin gave one")
	}
}

// A scratch file sealed under its own path: its bytes copied where a durable file of its name would be do not open
// there, as no moved file does.
func TestAScratchFilePassesForNoDurableOne(t *testing.T) {
	instance, backend, _ := enrolledInstance(t)
	store := storeOf(t, instance, testNetworkId, evsComponentName)
	writeStoreFile(t, scratchStoreOf(store), "moved", []byte("scratch bytes"))
	sealed := readBackend(t, backend, networkFilePath(testNetworkId, networkScratchPath(evsComponentName+"/moved")))
	if err := writeBackendFile(backend, networkFilePath(testNetworkId, evsComponentName+"/moved"), sealed); err != nil {
		t.Fatal(err)
	}
	read, err := readStoreFile(store, "moved")
	requireSealFailed(t, "a scratch file moved out", read, err)
}

// Exercises the scratch and durable paths over the memory backend.
func TestScratchWritesSyncNothing(t *testing.T) {
	backend := &scratchTestCountingBackend{SidecarStoreBackend: NewSidecarMemoryBackend()}
	_, store := scratchTestEnrolledInstance(t, backend, newFakeKeyStore())
	backend.fileSyncs.Store(0)
	backend.directorySyncs.Store(0)

	requireScratchBlobAndFileRoundTrip(t, store)
	if files, directories := backend.fileSyncs.Load(), backend.directorySyncs.Load(); files != 0 || directories != 0 {
		t.Fatalf("scratch writes synced %d files and %d directories", files, directories)
	}

	// the store's own, each file synced and its directory, and each removal's directory
	content := blobTestContent("synced nothing", blobChunkByteCount)
	for index := range 8 {
		writeStoreFile(t, store, blobChunkName("durable", index), content)
	}
	if err := store.Remove(blobChunkName("durable", 0)); err != nil {
		t.Fatal(err)
	}
	if files, directories := backend.fileSyncs.Load(), backend.directorySyncs.Load(); files != 8 || directories != 9 {
		t.Fatalf("durable writes and removal synced %d files and %d directories, want 8 and 9", files, directories)
	}
}

// Writes, reads and closes a spilled blob, then writes and removes a scratch file in a separate directory.
func requireScratchBlobAndFileRoundTrip(t *testing.T, store SidecarStore) {
	t.Helper()
	chunkCount := 8
	content := blobTestContent("synced nothing", chunkCount*blobChunkByteCount)
	blob, err := CopyToBlob(store, NewBlobBudget(0), newBlobTestSource("synced nothing", int64(len(content))), -1)
	if err != nil {
		t.Fatalf("writing a scratch blob returned %v", err)
	}
	defer blob.Close()
	if !blob.stored || blob.chunkCount != chunkCount {
		t.Fatalf("a blob of %d chunks, stored %t", blob.chunkCount, blob.stored)
	}
	read := make([]byte, len(content))
	if n, err := blob.ReadAt(read, 0); err != nil || n != len(content) || !bytes.Equal(read, content) {
		t.Fatalf("the scratch blob read back %d bytes with error %v", n, err)
	}
	if err := blob.Close(); err != nil {
		t.Fatalf("closing a scratch blob returned %v", err)
	}
	scratch := scratchStoreOf(store)
	writeStoreFile(t, scratch, "parts/1", []byte("a part in flight"))
	if err := scratch.Remove("parts/1"); err != nil {
		t.Fatal(err)
	}
}

// What the last instance left in the scratch directory is gone when the next opens on the same backend, and the
// store's own files stand.
func TestScratchFilesGoAtTheNextStart(t *testing.T) {
	instance, backend, keyStore := enrolledInstance(t)
	store := storeOf(t, instance, testNetworkId, evsComponentName)
	writeStoreFile(t, scratchStoreOf(store), "spill/a-00000000", []byte("left by a crash"))
	writeStoreFile(t, scratchStoreOf(store), "parts/p/1", []byte("left by a crash"))
	writeStoreFile(t, store, "kept", []byte("durable bytes"))
	instance.Close()

	reopened := newInstanceOn(t, backend, keyStore)
	if err := reopened.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	store = storeOf(t, reopened, testNetworkId, evsComponentName)
	if entries, err := scratchStoreOf(store).List(""); err != nil || len(entries) != 0 {
		t.Errorf("the next start left %v: %v", entries, err)
	}
	requireStoreFile(t, store, "kept", []byte("durable bytes"))
	if entries, err := backend.List(networkFilePath(testNetworkId, networkScratchName)); err != nil || len(entries) != 0 {
		t.Errorf("the backend holds %v: %v", entries, err)
	}
}

// A rotation re-seals a scratch blob without syncing its files or directories. Durable files and key wraps
// still sync, and the old root goes while the scratch blob and durable files remain readable.
func TestARotationReSealsScratchFiles(t *testing.T) {
	paths := &scratchTestSyncPaths{
		files:       map[string]int{},
		directories: map[string]int{},
	}
	backend := &scratchTestCountingBackend{SidecarStoreBackend: NewSidecarMemoryBackend(), syncPaths: paths}
	instance, store := scratchTestEnrolledInstance(t, backend, newFakeKeyStore())
	writeStoreFile(t, store, "kept", []byte("durable bytes"))
	content := blobTestContent("rotated", 3*blobChunkByteCount+11)
	blob, err := CopyToBlob(store, NewBlobBudget(0), newBlobTestSource("rotated", int64(len(content))), -1)
	if err != nil {
		t.Fatal(err)
	}
	defer blob.Close()
	paths.stateLock.Lock()
	clear(paths.files)
	clear(paths.directories)
	paths.stateLock.Unlock()
	if err := instance.RotateKeychain(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	paths.stateLock.Lock()
	files := maps.Clone(paths.files)
	directories := maps.Clone(paths.directories)
	paths.stateLock.Unlock()
	wantFiles := map[string]int{
		unlockWrapPath:                                           2,
		keychainWrapPath(testNetworkId):                          2,
		networkFilePath(testNetworkId, keychainRecordsName):      1,
		networkFilePath(testNetworkId, evsComponentName+"/kept"): 1,
	}
	// The rotation also syncs the network and the durable component directories before dropping the old root.
	wantDirectories := map[string]int{
		".":                                 2,
		networkDirectoryPath(testNetworkId): 4,
		networkFilePath(testNetworkId, evsComponentName): 2,
	}
	if !maps.Equal(files, wantFiles) || !maps.Equal(directories, wantDirectories) {
		t.Errorf("rotation file syncs %v, want %v. Directory syncs %v, want %v", files, wantFiles, directories, wantDirectories)
	}
	requireRotationFinished(t, instance, backend, testNetworkId)
	requireStoreFile(t, store, "kept", []byte("durable bytes"))
	read := make([]byte, len(content))
	if n, err := blob.ReadAt(read, 0); err != nil || n != len(content) || string(read) != string(content) {
		t.Fatalf("a blob written before the rotation read %d bytes after it: %v", n, err)
	}
}
