//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The working set of `ur storage export` and `import` (§11.15's 4 MiB; owner decisions 814 to 816; §22.5's heap
// probe): a store whose objects are many times the bound is exported, and its export checked whole and restored, each
// in a child process under sidecartest/heapprobe, the heap's growth held under 4 MiB. A copy that held an object whole
// would hold 16 MiB. Each case is a test of its own, since a child runs one measure and the import needs an export
// made outside its measure. Synthetic values only.

package sidecar_test

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"runtime"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/heapprobe"
)

// §11.15's working set.
const storageExportProbeLimit = 4 << 20

// An object's size, four times the bound, and how many the store holds.
const (
	storageExportProbeObjectByteCount = 16 << 20
	storageExportProbeObjectCount     = 3
)

// A body of byteCount bytes that holds none of them: each byte its offset's and its seed's.
type storageExportProbeBody struct {
	seed      byte
	offset    int64
	byteCount int64
}

func (self *storageExportProbeBody) Read(p []byte) (int, error) {
	if self.offset == self.byteCount {
		return 0, io.EOF
	}
	count := int(min(int64(len(p)), self.byteCount-self.offset))
	for i := range count {
		position := self.offset + int64(i)
		p[i] = byte(position) ^ byte(position>>11) ^ self.seed
	}
	self.offset += int64(count)
	return count, nil
}

// A store with its log and storageExportProbeObjectCount large objects, streamed in.
func newStorageExportProbeStore(t *testing.T) *storageExportTestStore {
	t.Helper()
	store := newStorageExportTestStore(t)
	cluster, err := store.backend.BlobStore().FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	for i := range storageExportProbeObjectCount {
		hash := sha256.New()
		if _, err := io.Copy(hash, &storageExportProbeBody{seed: byte(i), byteCount: storageExportProbeObjectByteCount}); err != nil {
			t.Fatal(err)
		}
		body := &storageExportProbeBody{seed: byte(i), byteCount: storageExportProbeObjectByteCount}
		key := fmt.Sprintf("seg/%s/probe-%d", sidecar.EvsKeyId(store.repoId), i)
		if _, err := cluster.PutStream(context.Background(), key, body, storageExportProbeObjectByteCount, hash.Sum(nil)); err != nil {
			t.Fatal(err)
		}
	}
	return store
}

func TestStorageExportWorkingSet(t *testing.T) {
	store := newStorageExportProbeStore(t)
	root := t.TempDir()
	heapprobe.Run(t, "export", func() {
		result, err := store.export(t, root, 0)
		if err != nil {
			t.Errorf("the export: %v", err)
			return
		}
		if result.WrittenByteCount < storageExportProbeObjectCount*storageExportProbeObjectByteCount {
			t.Errorf("the export wrote %d bytes", result.WrittenByteCount)
		}
	}, storageExportProbeLimit)
	runtime.KeepAlive(store)
}

func TestStorageImportWorkingSet(t *testing.T) {
	store := newStorageExportProbeStore(t)
	root := t.TempDir()
	if _, err := store.export(t, root, 0); err != nil {
		t.Fatal(err)
	}
	destination := newStorageExportTestBackend(t, store.clock, nil)
	folder, err := sidecar.NewStorageDirFolder(root)
	if err != nil {
		t.Fatal(err)
	}
	heapprobe.Run(t, "import", func() {
		ctx := context.Background()
		offer, err := sidecar.ImportStorageCheck(ctx, folder, &sidecar.StorageExportCheck{NetworkId: store.networkId}, nil)
		if err != nil {
			t.Errorf("the check: %v", err)
			return
		}
		defer offer.Reader.Close()
		written, err := offer.RestoreInto(ctx, destination)
		if err != nil || uint64(written) != offer.Reader.Manifest().GetObjectCount() {
			t.Errorf("the restore wrote %d objects: %v", written, err)
		}
	}, storageExportProbeLimit)
	runtime.KeepAlive(store)
	runtime.KeepAlive(destination)
}
