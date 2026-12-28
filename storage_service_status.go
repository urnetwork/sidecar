//go:build !sidecar_http && !ios_extension

// A held store's status (§11.13.1's status row; D-EVS-79): GET /evs/v1/store/status, which any sidecar the store
// admits may ask, so a device whose store another holds shows the holder's state, and StorageService.Status, which the
// holder's own §5.4 SidecarStorageState takes its StoreBytes, CapBytes, DiskBytes, FreeBytes, Full and migrations
// from: the store's StorageCap (storage_cap.go) samples the disk afresh for each. An iPhone or iPad keeps its disk's size
// and free space out of the first, which a peer reads as a disk its holder doesn't know (storageDiskStaysHere).

package sidecar

import (
	"net/http"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// What a held store reports.
type StorageServiceStatus struct {
	// The store's files' sizes, as the backend counts them, and whether every one is counted yet.
	StoreBytes   int64
	StoreCounted bool
	// The holder's cap; 0: none.
	CapBytes int64
	// The disk holding the store, and its free bytes.
	DiskBytes int64
	FreeBytes int64
	// Storage.ReserveByteCount.
	ReserveBytes int64
	// The store refuses pushes that add payload: at its cap, or its disk under the reserve.
	Full bool
	// Each migration running into the store, by id.
	Migrations []*protocol.EvsStoreMigration
}

// The store's status now.
func (self *StorageService) Status() (*StorageServiceStatus, error) {
	if !self.indexerCurrent() {
		return nil, ErrStorageStoreUnreachable
	}
	// a fresh disk sample, so a status asked for reads the disk as it is
	_ = self.cap.SampleDisk()
	capStatus, counted := self.cap.statusWithCount()
	status := &StorageServiceStatus{
		StoreBytes:   capStatus.StoreBytes,
		StoreCounted: counted,
		CapBytes:     capStatus.CapBytes,
		DiskBytes:    capStatus.DiskBytes,
		FreeBytes:    capStatus.FreeBytes,
		ReserveBytes: self.settings.ReserveByteCount,
		Full:         capStatus.Full,
	}
	self.stateLock.Lock()
	for migrationId, migration := range self.migrations {
		status.Migrations = append(status.Migrations, &protocol.EvsStoreMigration{
			MigrationId:    migrationId.Bytes(),
			State:          migration.state,
			ByteCount:      uint64(migration.byteCount),
			MovedByteCount: uint64(migration.movedByteCount),
		})
	}
	self.stateLock.Unlock()
	slices.SortFunc(status.Migrations, func(a *protocol.EvsStoreMigration, b *protocol.EvsStoreMigration) int {
		return slices.Compare(a.GetMigrationId(), b.GetMigrationId())
	})
	return status, nil
}

// GET /evs/v1/store/status: an admitted peer's, or the holder's own sidecar's, EvsStoreStatus.
func (self *StorageService) serveStatus(w http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	peer, ok := StoragePeerOf(request.Context())
	if !ok || !(peer.InProcess || peer.Class == StoragePeerAdmitted) {
		http.Error(w, "storage peer refused", http.StatusForbidden)
		return
	}
	status, err := self.Status()
	if err != nil {
		http.Error(w, "the store's status is unavailable", http.StatusServiceUnavailable)
		return
	}
	answer := &protocol.EvsStoreStatus{
		StoreByteCount:    uint64(max(0, status.StoreBytes)),
		CapByteCount:      uint64(status.CapBytes),
		DiskByteCount:     uint64(max(0, status.DiskBytes)),
		DiskFreeByteCount: uint64(max(0, status.FreeBytes)),
		ReserveByteCount:  uint64(status.ReserveBytes),
		Migrations:        status.Migrations,
	}
	if self.cap.diskStaysHere && !peer.InProcess {
		answer.DiskByteCount, answer.DiskFreeByteCount = 0, 0
	}
	body, err := proto.Marshal(answer)
	if err != nil {
		http.Error(w, "the store's status is unavailable", http.StatusInternalServerError)
		return
	}
	// A capped reader needs a complete count from this sample. A negative count was clamped on the wire.
	if status.StoreCounted && 0 <= status.StoreBytes {
		w.Header().Set("X-Urnetwork-Store-Counted", "1")
	}
	w.Header().Set("Content-Type", "application/x-protobuf")
	_, _ = w.Write(body)
}
