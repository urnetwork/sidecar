//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

// The seam between a Sidecar and what keeps its stores (storage_held.go). Synthetic values only.

import (
	"context"
	"errors"
	"testing"
)

// This package's tests hold stores with engines of their own.
func init() {
	LinkStorageService()
}

// Runs restore over the closed store's own backend.
func (self *storageComponent) restoreAlone(ctx context.Context, networkId Id, restore func(backend *StorageBackend) error) error {
	return self.withAloneDisk(ctx, networkId, func(disk StorageAloneDisk) error {
		return restore(disk.(*storageLocalDisk).backend)
	})
}

// A host's own keeper: this program's, whose openings are counted and refused with a planted error.
type storageHeldTestKeeper struct {
	StorageKeeper
	opened  []*StorageHeldArgs
	refusal error
	disks   []string
}

func (self *storageHeldTestKeeper) OpenHeld(ctx context.Context, args *StorageHeldArgs) (StorageHeld, error) {
	self.opened = append(self.opened, args)
	if self.refusal != nil {
		return nil, self.refusal
	}
	return self.StorageKeeper.OpenHeld(ctx, args)
}

func (self *storageHeldTestKeeper) OpenAloneDisk(ctx context.Context, directory string) (StorageAloneDisk, error) {
	self.disks = append(self.disks, directory)
	return self.StorageKeeper.OpenAloneDisk(ctx, directory)
}

// A host whose program has no engines holds its store by its own keeper: at the opening, for a restore, and at a sign-out's
// read. What the keeper refuses is the reason that a page shows.
func TestStorageComponentKeepsItsStoreWithTheHostsKeeper(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	if err := sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.LastMode, record.LastHolderId = string(StorageModeIsland), &thisId
	}); err != nil {
		t.Fatal(err)
	}
	component := newTestStorageComponent(t, sidecar, true)
	sidecar.leg = &sidecarConnectLeg{sidecar: sidecar, components: []SidecarComponent{component}}
	keeper := &storageHeldTestKeeper{StorageKeeper: component.keeper(), refusal: ErrStorageUnsupported}
	component.engines, component.hostKeeper = nil, keeper
	if !component.holdsStores() {
		t.Fatal("a host with a keeper holds no stores")
	}
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
	if component.held() != nil || !errors.Is(sidecar.StorageOpenError(), ErrStorageUnsupported) {
		t.Fatalf("a refused opening: %v", sidecar.StorageOpenError())
	}
	keeper.refusal = nil
	component.reconcile()
	held := component.held()
	if held == nil || sidecar.StorageOpenError() != nil {
		t.Fatalf("the store did not open: %v", sidecar.StorageOpenError())
	}
	args := keeper.opened[len(keeper.opened)-1]
	if args.NetworkId != testNetworkId || !args.AppHost || args.Network || args.ReadOnly || args.Host.HolderId() != sidecar.currentIdentity().SidecarId {
		t.Fatalf("opened with %+v", args)
	}
	if err := component.withAloneDisk(t.Context(), testNetworkId, func(disk StorageAloneDisk) error {
		if held.Context().Err() == nil {
			t.Error("the store is open beside its disk")
		}
		_, err := disk.Unfinished(t.Context(), testNetworkId)
		return err
	}); !errors.Is(err, ErrStorageRecoveryAbsent) {
		t.Fatalf("a store that no restore stopped in: %v", err)
	}
	if len(keeper.disks) != 1 || keeper.disks[0] != held.Directory() || component.held() == nil || component.held() == held {
		t.Fatalf("the disks %v of the store at %s", keeper.disks, held.Directory())
	}
	component.closeStore()
	read, err := component.openStoreToRead(t.Context(), testNetworkId, Id{})
	if err != nil {
		t.Fatal(err)
	}
	if err := read.Close(); err != nil || !keeper.opened[len(keeper.opened)-1].ReadOnly {
		t.Fatalf("the read: %v", err)
	}
	component.hostKeeper = nil
	if component.holdsStores() || component.keeper() != nil {
		t.Fatal("a host with neither engines nor a keeper holds stores")
	}
}
