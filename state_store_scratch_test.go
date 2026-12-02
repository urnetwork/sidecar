// A store's scratch twin (state_store.go's scratchStoreOf): its files read back as any do, apart from the store's
// own, which it neither lists nor opens, nor they its; none passes for a durable file; nothing it writes or removes is
// synced; a rotation re-seals it as it does every file; and an instance's start sweeps it, here on the memory backend.
// The OS backend's sweep and a blob write's pace on a disk are state_store_scratch_os_test.go's.

package sidecar

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
)

// A backend that counts the fsyncs asked of it: each temp file's Sync and each SyncDirectory.
type scratchTestCountingBackend struct {
	SidecarStoreBackend
	fileSyncs      *atomic.Int64
	directorySyncs *atomic.Int64
}

func newScratchTestCountingBackend(backend SidecarStoreBackend) scratchTestCountingBackend {
	return scratchTestCountingBackend{SidecarStoreBackend: backend, fileSyncs: &atomic.Int64{}, directorySyncs: &atomic.Int64{}}
}

// A temp file whose Sync is counted.
func (self scratchTestCountingBackend) CreateTemp() (SidecarStoreBackendFile, error) {
	file, err := self.SidecarStoreBackend.CreateTemp()
	if err != nil {
		return nil, err
	}
	return scratchTestCountingFile{SidecarStoreBackendFile: file, syncs: self.fileSyncs}, nil
}

// Counted, then done.
func (self scratchTestCountingBackend) SyncDirectory(path string) error {
	self.directorySyncs.Add(1)
	return self.SidecarStoreBackend.SyncDirectory(path)
}

// A temp file whose Sync is counted.
type scratchTestCountingFile struct {
	SidecarStoreBackendFile
	syncs *atomic.Int64
}

// Counted, then done.
func (self scratchTestCountingFile) Sync() error {
	self.syncs.Add(1)
	return self.SidecarStoreBackendFile.Sync()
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

// A scratch twin's writes and removals sync nothing, file or directory, where the store's sync each.
func TestScratchWritesSyncNothing(t *testing.T) {
	backend := newScratchTestCountingBackend(NewSidecarMemoryBackend())
	instance := newInstanceOn(t, backend, newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	store := storeOf(t, instance, testNetworkId, evsComponentName)
	backend.fileSyncs.Store(0)
	backend.directorySyncs.Store(0)

	// a blob of eight chunks, read back and closed, and a scratch file written and removed
	content := blobTestContent("synced nothing", 8*blobChunkByteCount)
	blob, err := CopyToBlob(store, NewBlobBudget(0), newBlobTestSource("synced nothing", int64(len(content))), -1)
	if err != nil {
		t.Fatal(err)
	}
	if !blob.stored || blob.chunkCount != 8 {
		t.Fatalf("a blob of %d chunks, stored %t", blob.chunkCount, blob.stored)
	}
	if err := blob.Close(); err != nil {
		t.Fatal(err)
	}
	scratch := scratchStoreOf(store)
	writeStoreFile(t, scratch, "parts/1", []byte("a part in flight"))
	if err := scratch.Remove("parts/1"); err != nil {
		t.Fatal(err)
	}
	if files, directories := backend.fileSyncs.Load(), backend.directorySyncs.Load(); files != 0 || directories != 0 {
		t.Fatalf("scratch writes synced %d files and %d directories", files, directories)
	}

	// the store's own, each file synced and its directory, and each removal's directory
	for index := range 8 {
		writeStoreFile(t, store, blobChunkName("durable", index), content[:blobChunkByteCount])
	}
	if err := store.Remove(blobChunkName("durable", 0)); err != nil {
		t.Fatal(err)
	}
	if files, directories := backend.fileSyncs.Load(), backend.directorySyncs.Load(); files != 8 || directories != 9 {
		t.Fatalf("durable writes synced %d files and %d directories, not 8 and 9", files, directories)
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

// A rotation re-seals a scratch file with every other, so a blob written before it reads after it, and the old root
// goes.
func TestARotationReSealsScratchFiles(t *testing.T) {
	instance, backend, _ := enrolledInstance(t)
	store := storeOf(t, instance, testNetworkId, evsComponentName)
	content := blobTestContent("rotated", 3*blobChunkByteCount+11)
	blob, err := CopyToBlob(store, NewBlobBudget(0), newBlobTestSource("rotated", int64(len(content))), -1)
	if err != nil {
		t.Fatal(err)
	}
	defer blob.Close()
	if err := instance.RotateKeychain(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	requireRotationFinished(t, instance, backend, testNetworkId)
	read := make([]byte, len(content))
	if n, err := blob.ReadAt(read, 0); err != nil || n != len(content) || string(read) != string(content) {
		t.Fatalf("a blob written before the rotation read %d bytes after it: %v", n, err)
	}
}
