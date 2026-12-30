//go:build !sidecar_http && !ios_extension

// What the storage's pages do in a store of their own on this device's disk: a full copy of the network's storage
// (storage_copies_state.go, storage_take_over.go), and an export that is brought back (storage_bring_back.go). Behind the same
// seam as the stores themselves (storage_held.go), so a program that links no storage service carries none of it. There, no
// full copy is kept, and an export is refused with errStorageNoEngines; a takeout still comes in.

package sidecar

import (
	"context"
	"time"
)

// The storage pages' steps that need a store of their own on this device's disk.
type storagePagesLocalSteps struct {
	keepCopy    func(self *Sidecar, ctx context.Context) time.Duration
	stepTake    func(self *Sidecar, ctx context.Context, take *storageTake) (time.Duration, error)
	checkExport func(self *Sidecar, ctx context.Context, picked StorageFolder) error
	checkCopy   func(self *Sidecar, ctx context.Context) error
	openExport  func(self *Sidecar, ctx context.Context, record *storageBackRecord) (*storageBackSource, error)
}

// nil until LinkStorageService.
var storagePagesLocal *storagePagesLocalSteps

// Fills in those steps, for a program that links the storage services.
func linkStoragePages() {
	storagePagesLocal = &storagePagesLocalSteps{
		keepCopy: (*Sidecar).keepStorageCopy, stepTake: (*Sidecar).stepStorageTake,
		checkExport: (*Sidecar).checkStorageBackExport, openExport: (*Sidecar).openStorageBackCopy,
		checkCopy: (*Sidecar).checkStorageBackCopy,
	}
}
