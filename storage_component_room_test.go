//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

import (
	"fmt"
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
