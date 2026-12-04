//go:build !js && !ios_extension

// A store's scratch twin on the OS backend (state_store.go's scratchStoreOf): the next instance's start takes the
// scratch directory away on disk, the store's own files standing. Blob chunks and other scratch files commit and
// disappear without fsync. A throughput measurement compares blob writes and durable writes on the same medium.

package sidecar

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// An enrolled instance on the OS backend at directory, and the evs component's store of it.
func scratchTestOsInstance(t *testing.T, directory string, keyStore SidecarKeyStore) (*SidecarInstance, SidecarStore) {
	t.Helper()
	backend, err := NewSidecarOsBackend(directory)
	if err != nil {
		t.Fatal(err)
	}
	return scratchTestEnrolledInstance(t, backend, keyStore)
}

// What an instance left in its networks' scratch directories, a blob's chunks and a component's temporary files, is
// gone from the disk when the next opens, before any network unlocks; the store's own files stand.
func TestScratchFilesGoFromTheDiskAtTheNextStart(t *testing.T) {
	directory := t.TempDir()
	keyStore := newFakeKeyStore()
	instance, store := scratchTestOsInstance(t, directory, keyStore)
	content := blobTestContent("left on disk", 2*blobChunkByteCount+5)
	blob, err := CopyToBlob(store, NewBlobBudget(0), newBlobTestSource("left on disk", int64(len(content))), -1)
	if err != nil {
		t.Fatal(err)
	}
	if !blob.stored {
		t.Fatal("a blob on no budget in memory")
	}
	writeStoreFile(t, scratchStoreOf(store), "parts/p/1", []byte("a part in flight"))
	writeStoreFile(t, store, "kept", []byte("durable bytes"))
	scratchDirectory := filepath.Join(directory, networkTreeName, testNetworkId.String(), networkScratchName)
	if entries, err := os.ReadDir(filepath.Join(scratchDirectory, evsComponentName, "spill")); err != nil || len(entries) != 3 {
		t.Fatalf("the blob's chunks on disk: %d, %v", len(entries), err)
	}
	// a crash: nothing closes the blob or removes the part
	instance.Close()

	backend, err := NewSidecarOsBackend(directory)
	if err != nil {
		t.Fatal(err)
	}
	reopened := newInstanceOn(t, backend, keyStore)
	if _, err := os.Stat(scratchDirectory); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the scratch directory stands after the next start: %v", err)
	}
	if err := reopened.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	store = storeOf(t, reopened, testNetworkId, evsComponentName)
	requireStoreFile(t, store, "kept", []byte("durable bytes"))
	if entries, err := scratchStoreOf(store).List(""); err != nil || len(entries) != 0 {
		t.Errorf("the scratch twin lists %v: %v", entries, err)
	}
	// and it works again from nothing
	again, err := CopyToBlob(store, NewBlobBudget(0), newBlobTestSource("again", 3*blobChunkByteCount), -1)
	if err != nil {
		t.Fatal(err)
	}
	if err := again.Close(); err != nil {
		t.Fatal(err)
	}
}

// A first spill and scratch reuse work on disk with syncs rejected, including syncs from creating directories.
// Fresh durable paths still sync the file, each new directory's parent and the rename's directory.
func TestABlobWriteIsNotFsyncBound(t *testing.T) {
	medium, err := NewSidecarOsBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	backend := &scratchTestCountingBackend{SidecarStoreBackend: medium}
	var directorySyncs atomic.Int64
	var rejectDirectorySync atomic.Bool
	medium.(*osStoreBackend).directorySync = func(directory string) error {
		directorySyncs.Add(1)
		if rejectDirectorySync.Load() {
			return errScratchTestSync
		}
		return syncOsDirectory(directory)
	}
	_, store := scratchTestEnrolledInstance(t, backend, newFakeKeyStore())
	backend.fileSyncs.Store(0)
	directorySyncs.Store(0)
	backend.rejectFileSync.Store(true)
	rejectDirectorySync.Store(true)
	defer backend.rejectFileSync.Store(false)
	defer rejectDirectorySync.Store(false)

	requireScratchBlobAndFileRoundTrip(t, store)
	if files, directories := backend.fileSyncs.Load(), directorySyncs.Load(); files != 0 || directories != 0 {
		t.Fatalf("OS scratch writes and removals attempted %d file and %d directory syncs", files, directories)
	}

	content := []byte("durable bytes")
	if err := putStoreFile(store, "failed-file-sync", content); !errors.Is(err, errScratchTestSync) {
		t.Fatalf("durable write with file sync rejected returned %v, want injected sync failure", err)
	}
	if files, directories := backend.fileSyncs.Load(), directorySyncs.Load(); files != 1 || directories != 0 {
		t.Fatalf("file sync failure attempted %d file and %d directory syncs, want 1 and 0", files, directories)
	}

	backend.rejectFileSync.Store(false)
	rejectDirectorySync.Store(false)
	backend.fileSyncs.Store(0)
	durableName := "durable/nested/file"
	writeStoreFile(t, store, durableName, content)
	requireStoreFile(t, store, durableName, content)
	// Three newly made directories (evs, durable, nested) and the directory of the renamed file.
	if files, directories := backend.fileSyncs.Load(), directorySyncs.Load(); files != 1 || directories != 4 {
		t.Fatalf("nested durable write attempted %d file and %d directory syncs, want 1 and 4", files, directories)
	}

	rejectDirectorySync.Store(true)
	failedName := "failed-parent-sync/nested/file"
	if err := putStoreFile(store, failedName, content); !errors.Is(err, errScratchTestSync) {
		t.Errorf("durable write with parent sync rejected returned %v, want injected sync failure", err)
	}
	if _, err := readStoreFile(store, failedName); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Errorf("durable file with parent sync rejected returned %v on open, want absent", err)
	}
	if files, directories := backend.fileSyncs.Load(), directorySyncs.Load(); files != 2 || directories != 5 {
		t.Errorf("parent sync failure brought totals to %d file and %d directory syncs, want 2 and 5", files, directories)
	}
	if err := store.Remove(durableName); !errors.Is(err, errScratchTestSync) {
		t.Errorf("durable removal with directory sync rejected returned %v, want injected sync failure", err)
	}
}

// Records wall-clock throughput for the same chunks committed as blob scratch files and as durable files.
// The ratio varies with filesystem and shared machine load.
func TestBlobScratchAndDurableThroughput(t *testing.T) {
	if testing.Short() {
		t.Skip("16 MiB through a sealed store on disk, half of it fsynced")
	}
	chunkCount := 128
	_, store := scratchTestOsInstance(t, t.TempDir(), newFakeKeyStore())
	content := blobTestContent("paced", blobChunkByteCount)

	start := time.Now()
	writer := NewBlobWriter(store, NewBlobBudget(0))
	for range chunkCount {
		if _, err := writer.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	blob, err := writer.Blob()
	if err != nil {
		t.Fatal(err)
	}
	scratchElapsed := time.Since(start)
	if !blob.stored || blob.chunkCount != chunkCount {
		t.Fatalf("a blob of %d chunks, stored %t", blob.chunkCount, blob.stored)
	}
	if err := blob.Close(); err != nil {
		t.Fatal(err)
	}

	start = time.Now()
	for index := range chunkCount {
		writeStoreFile(t, store, blobChunkName("durable", index), content)
	}
	durableElapsed := time.Since(start)

	scratchRate := float64(chunkCount*blobChunkByteCount) / scratchElapsed.Seconds() / (1024 * 1024)
	durableRate := float64(chunkCount*blobChunkByteCount) / durableElapsed.Seconds() / (1024 * 1024)
	t.Logf("%d chunks of 64 KiB: a blob's scratch files in %v (%.1f MiB/s), the store's durable files in %v (%.1f MiB/s)",
		chunkCount, scratchElapsed.Round(time.Millisecond), scratchRate, durableElapsed.Round(time.Millisecond), durableRate)
}
