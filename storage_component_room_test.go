//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

import (
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A disk another program may fill, which makes no store's directory while it is full.
type storageRoomTestFs struct {
	StorageFs
	full atomic.Bool
}

func (self *storageRoomTestFs) OpenStorageRoot(directory string) (StorageRoot, error) {
	if self.full.Load() {
		return nil, fmt.Errorf("%w: mkdir", ErrStorageDiskFull)
	}
	return self.StorageFs.OpenStorageRoot(directory)
}

// The device that gave the network's store to another one opens the store it gave for the rest of what that held. Where
// that one doesn't open, its status doesn't tell the person that the network's store, open on the other device, is not.
func TestStorageStatusTellsOnlyOfTheNetworksOwnStoreThatItIsNotOpen(t *testing.T) {
	thisId, keeperId := NewId(), NewId()
	for _, c := range []struct {
		holderId Id
		notOpen  string
	}{{holderId: keeperId}, {holderId: thisId, notOpen: StorageNotOpenDiskFull}} {
		instance, _, _ := enrolledInstance(t)
		sidecar := newTestStorageSidecar(t, instance, thisId)
		sidecar.clock = &testStorageClock{now: time.Unix(1_800_000_000, 0)}
		inUse := storageStateStoreRef(StorageStoreRef{Mode: StorageModeNetwork, HolderId: &c.holderId, GenesisSha256: storageCurrentTestGenesis("the network's store")})
		if err := sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
			record.LastMode, record.LastHolderId, record.StoreInUse = string(StorageModeNetwork), &c.holderId, &inUse
			record.StoreLeft = c.holderId != thisId
		}); err != nil {
			t.Fatal(err)
		}
		component := newTestStorageComponent(t, sidecar, false)
		disk := &storageRoomTestFs{StorageFs: component.fs}
		component.fs = disk
		disk.full.Store(true)
		component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
		waits := func() bool {
			component.stateLock.Lock()
			defer component.stateLock.Unlock()
			return component.notOpen == StorageNotOpenDiskFull && component.stopRetry != nil
		}()
		state := sidecar.StorageStatus()
		if !waits || state.HolderThis != (c.holderId == thisId) || state.NotOpen != c.notOpen {
			t.Errorf("held here %t: the store is tried again %t, the status is %+v", c.holderId == thisId, waits, state)
		}
	}
}

// A NAS that starts on a full disk can't open the store the network's other devices use, and says so. It opens it by
// itself soon after there is room, with no restart, no limits answer and no network, and a lock ends the tries.
func TestStorageComponentOpensItsStoreOnceItsDiskHasRoom(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	clock := &testStorageClock{now: time.Unix(1_800_000_000, 0)}
	sidecar.clock = clock
	if err := sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.LastMode, record.LastHolderId = string(StorageModeIsland), &thisId
	}); err != nil {
		t.Fatal(err)
	}
	component := newTestStorageComponent(t, sidecar, false)
	disk := &storageRoomTestFs{StorageFs: component.fs}
	component.fs = disk
	events := recordStorageEvents(sidecar)
	interval := sidecar.storageOpenRetryInterval()
	env := &SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log}

	disk.full.Store(true)
	component.Opened(env)
	for try := range 3 {
		if state := sidecar.StorageStatus(); component.Service() != nil || state.NotOpen != StorageNotOpenDiskFull || !state.HolderThis {
			t.Fatalf("after try %d on a full disk the status is %+v", try, state)
		}
		clock.advance(interval)
	}
	if told := events.list(); len(told) == 0 || told[len(told)-1].NotOpen != StorageNotOpenDiskFull {
		t.Fatalf("the events told %+v", told)
	}
	disk.full.Store(false)
	clock.advance(interval)
	if state := sidecar.StorageStatus(); component.Service() == nil || state.NotOpen != "" || !state.HolderReachable {
		t.Fatalf("with room again the status is %+v", state)
	}
	if told := events.list(); told[len(told)-1].NotOpen != "" {
		t.Fatalf("the last event still tells %+v", told[len(told)-1])
	}

	component.Locked()
	disk.full.Store(true)
	component.Opened(env)
	component.Locked()
	disk.full.Store(false)
	clock.advance(interval)
	if state := sidecar.StorageStatus(); component.Service() != nil || state.NotOpen != "" {
		t.Fatalf("a locked device opened its store, or tells of one: %+v", state)
	}
}

// The codes a support log was told, in order.
type storageOpenTestSupportLog struct {
	stateLock sync.Mutex
	codes     []SupportLogCode
}

func (self *storageOpenTestSupportLog) Event(code SupportLogCode, fields ...SupportLogField) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.codes = append(self.codes, code)
}

func (self *storageOpenTestSupportLog) told() []SupportLogCode {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.codes)
}

// The daemon's support log, which a person sends with a report, learns that the held store did not open: once, though it
// is tried again each minute, and once more where it does not open again later.
func TestStorageComponentTellsTheSupportLogOnceOfAStoreThatDoesNotOpen(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	clock := &testStorageClock{now: time.Unix(1_800_000_000, 0)}
	sidecar.clock = clock
	log := &storageOpenTestSupportLog{}
	sidecar.settings.SupportLog = log
	if err := sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.LastMode, record.LastHolderId = string(StorageModeIsland), &thisId
	}); err != nil {
		t.Fatal(err)
	}
	component := newTestStorageComponent(t, sidecar, false)
	disk := &storageRoomTestFs{StorageFs: component.fs}
	component.fs = disk
	env := &SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log}
	want := []SupportLogCode{}
	for range 2 {
		disk.full.Store(true)
		component.Opened(env)
		for range 3 {
			clock.advance(sidecar.storageOpenRetryInterval())
		}
		want = append(want, SupportLogCodeStorageOpenFailed)
		if told := log.told(); !slices.Equal(told, want) {
			t.Fatalf("after three more tries the support log holds %v, want %v", told, want)
		}
		disk.full.Store(false)
		clock.advance(sidecar.storageOpenRetryInterval())
		if component.Service() == nil {
			t.Fatal("the store did not open")
		}
		component.Locked()
	}
}

// The store an export brought back tells the support log that it did not open as the store in use does: once, though
// each look tries it again, and once more where it does not open again later (DESIGN-COMPUTE 28.7).
func TestARestoredStoreTellsTheSupportLogOnceThatItDoesNotOpen(t *testing.T) {
	loss := newStorageRestoreTestLoss(t)
	phone := newStorageRestoreTestPhone(t, loss)
	if err := phone.importExport(t.Context(), loss.folder); err != nil {
		t.Fatal(err)
	}
	log := &storageOpenTestSupportLog{}
	phone.sidecar.settings.SupportLog = log
	disk := &storageRoomTestFs{StorageFs: phone.disk}
	phone.component.fs = disk
	want := []SupportLogCode{}
	for range 2 {
		phone.component.closeRestored()
		disk.full.Store(true)
		for range 3 {
			phone.component.syncRestored()
		}
		want = append(want, SupportLogCodeStorageOpenFailed)
		if told := log.told(); !slices.Equal(told, want) {
			t.Fatalf("after three tries the support log holds %v, want %v", told, want)
		}
		disk.full.Store(false)
		phone.component.syncRestored()
		if service, _ := phone.component.restoredService(); service == nil {
			t.Fatal("the restored store did not open once there was room")
		}
	}
}
