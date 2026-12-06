//go:build !sidecar_http && !sidecar_page && !ios_extension

// A held store's status (§11.13.1's status row; D-EVS-79): GET /evs/v1/store/status, which any sidecar the store
// admits may ask, so a device whose store another holds shows the holder's state, and StorageService.Status, which the
// holder's own §5.4 SidecarStorageState takes its StoreBytes, CapBytes, DiskBytes, FreeBytes, Full and migrations
// from. Each reads the disk's size and free space afresh, which the cap's reserve check then reads (storage_service.go).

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

// Reads the disk afresh, keeping it for the reserve check.
func (self *StorageService) refreshDisk() (*StorageDiskSpace, error) {
	disk, err := self.backend.DiskSpace()
	if err != nil {
		return nil, err
	}
	self.disk.Store(disk)
	return disk, nil
}

// The store's status now.
func (self *StorageService) Status() (*StorageServiceStatus, error) {
	disk, err := self.refreshDisk()
	if err != nil {
		return nil, err
	}
	storeBytes, counted := self.backend.ByteCount()
	status := &StorageServiceStatus{
		StoreBytes:   storeBytes,
		StoreCounted: counted,
		CapBytes:     self.capByteCount.Load(),
		DiskBytes:    disk.ByteCount,
		FreeBytes:    disk.FreeByteCount,
		ReserveBytes: self.settings.ReserveByteCount,
	}
	status.Full = storageServiceCaps{service: self}.CapRefusal() != nil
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
	body, err := proto.Marshal(&protocol.EvsStoreStatus{
		StoreByteCount:    uint64(max(0, status.StoreBytes)),
		CapByteCount:      uint64(status.CapBytes),
		DiskByteCount:     uint64(max(0, status.DiskBytes)),
		DiskFreeByteCount: uint64(max(0, status.FreeBytes)),
		ReserveByteCount:  uint64(status.ReserveBytes),
		Migrations:        status.Migrations,
	})
	if err != nil {
		http.Error(w, "the store's status is unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-protobuf")
	_, _ = w.Write(body)
}
