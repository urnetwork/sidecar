//go:build !js && !ios_extension

// A store's scratch twin on the OS backend (state_store.go's scratchStoreOf): the next instance's start takes the
// scratch directory away on disk, the store's own files standing; and a blob's write, its chunks scratch files, is no
// longer bound to fsync's pace, as a durable file of each chunk is. js has no files.

package sidecar

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// An enrolled instance on the OS backend at directory, and the evs component's store of it.
func scratchTestOsInstance(t *testing.T, directory string, keyStore SidecarKeyStore, enroll bool) (*SidecarInstance, SidecarStore) {
	t.Helper()
	backend, err := NewSidecarOsBackend(directory)
	if err != nil {
		t.Fatal(err)
	}
	instance := newInstanceOn(t, backend, keyStore)
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	if enroll {
		enrollTestNetwork(t, instance, testNetworkId)
	}
	return instance, storeOf(t, instance, testNetworkId, evsComponentName)
}

// What an instance left in its networks' scratch directories, a blob's chunks and a component's temporary files, is
// gone from the disk when the next opens, before any network unlocks; the store's own files stand.
func TestScratchFilesGoFromTheDiskAtTheNextStart(t *testing.T) {
	directory := t.TempDir()
	keyStore := newFakeKeyStore()
	instance, store := scratchTestOsInstance(t, directory, keyStore, true)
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

// A blob's write is no longer bound to fsync's pace: 128 chunks through a blob on the disk, each a scratch file, take
// a fraction of what the same chunks take as the store's durable files, each two fsyncs (F_FULLFSYNC on darwin), on a
// medium where an fsync costs anything. On one where it costs nothing, a tmpfs's, both are logged and neither held.
func TestABlobWriteIsNotFsyncBound(t *testing.T) {
	if testing.Short() {
		t.Skip("16 MiB through a sealed store on disk, half of it fsynced")
	}
	const chunkCount = 128
	_, store := scratchTestOsInstance(t, t.TempDir(), newFakeKeyStore(), true)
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
	// where an fsync costs at least a millisecond a file, a blob's write takes under a quarter of the durable files'
	if time.Millisecond*chunkCount <= durableElapsed && durableElapsed/4 <= scratchElapsed {
		t.Errorf("a blob's write took %v, the durable files' %v: still bound to fsync's pace", scratchElapsed, durableElapsed)
	}
}
