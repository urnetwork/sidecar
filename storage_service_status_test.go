//go:build (darwin || linux || windows) && !sidecar_http && !sidecar_page && !ios_extension

// A local status read across the first recount of a reopened store.

package sidecar

import "testing"

// The real backend with a fixed disk sample and a one-shot callback after the next post-sample count.
type storageStatusRecountStore struct {
	*StorageBackend
	disk    *StorageDiskSpace
	sampled bool
	recount func()
}

// Marks the boundary between the disk baseline and the count for status.
func (self *storageStatusRecountStore) DiskSpace() (*StorageDiskSpace, error) {
	self.sampled = true
	return self.disk, nil
}

// Finish the walk after the backend releases its lock but before the caller uses the result.
func (self *storageStatusRecountStore) ByteCount() (int64, bool) {
	size, counted := self.StorageBackend.ByteCount()
	if self.sampled && self.recount != nil {
		self.recount()
		self.recount = nil
	}
	return size, counted
}

// Even if the walk completes during Status, only the next status can use the new total and report it as complete.
func TestStorageServiceStatusAcrossFirstRecount(t *testing.T) {
	disk, err := NewStorageOsFs(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	open := func() *StorageBackend {
		t.Helper()
		backend, err := OpenStorageBackend(disk, "network", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { backend.Close() })
		return backend
	}
	first := open()
	cluster, err := first.BlobStore().FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cluster.PutIfNoneMatch(t.Context(), "head/a/b", []byte("old"), nil); err != nil {
		t.Fatal(err)
	}
	whole, _ := first.ByteCount()
	if whole <= 0 {
		t.Fatal("empty store before reopen")
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	backend := open()
	settings := DefaultSidecarStorageSettings()
	settings.ReserveByteCount = 1024
	limits := DefaultStorageCapSettings()
	limits.ReserveByteCount = settings.ReserveByteCount
	limits.CapByteCount = whole
	space := &StorageDiskSpace{ByteCount: 64 * 1024, FreeByteCount: settings.ReserveByteCount}
	store := &storageStatusRecountStore{StorageBackend: backend, disk: space}
	storageCap, err := NewStorageCap(&StorageCapArgs{Store: store, Settings: limits})
	if err != nil {
		t.Fatal(err)
	}
	service := &StorageService{backend: backend, cap: storageCap, settings: settings}
	store.sampled = false
	store.recount = func() {
		if size, err := backend.CountBytes(t.Context()); err != nil || size != whole {
			t.Fatalf("recount got %d, %v, want %d", size, err, whole)
		}
	}
	status := func() *StorageServiceStatus {
		t.Helper()
		got, err := service.Status()
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	before := status()
	if store.recount != nil {
		t.Fatal("status did not read the count after sampling the disk")
	}
	if before.StoreBytes != 0 || before.StoreCounted || before.Full || before.FreeBytes != space.FreeByteCount {
		t.Fatalf("during recount got bytes %d, counted %t, full %t, free %d",
			before.StoreBytes, before.StoreCounted, before.Full, before.FreeBytes)
	}
	// The files the recount found were on the disk when it was sampled: they take nothing from its free space.
	since := storageCap.Status()
	if since.StoreBytes != whole || !since.Full || since.FreeBytes != space.FreeByteCount {
		t.Fatalf("since the first sample got %+v", since)
	}
	after := status()
	if after.StoreBytes != whole || !after.StoreCounted || !after.Full || after.CapBytes != whole || after.FreeBytes != space.FreeByteCount {
		t.Fatalf("at the exact cap after recount got %+v", after)
	}

	if err := service.SetCap(0); err != nil {
		t.Fatal(err)
	}
	if got := status(); got.Full || got.FreeBytes != got.ReserveBytes || got.CapBytes != 0 {
		t.Fatalf("at the exact reserve got %+v", got)
	}
	space.FreeByteCount -= 1
	if got := status(); !got.Full || got.FreeBytes != space.FreeByteCount {
		t.Fatalf("below reserve got %+v", got)
	}
	store.disk = nil
	if got := status(); !got.Full || got.DiskBytes != 0 || got.FreeBytes != 0 || !got.StoreCounted || got.StoreBytes != whole {
		t.Fatalf("unknown disk got %+v", got)
	}
}
