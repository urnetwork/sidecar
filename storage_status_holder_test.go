//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

package sidecar

// Whom the status names as the holder while the network's store moves (storage_status.go's storageStatusHolderInUse).

import "testing"

// The status of the device that held the network's store names the next holder once the store has left: what its clients
// use is still the store it held, which says nothing of who holds the network's now. Until then it names itself.
func TestTheStatusNamesTheNextHolderOnceTheStoreHasLeft(t *testing.T) {
	across := newStorageAcrossTestNet(t)
	device := newStorageJoinTestDevice(t, across.net.networkId, across.holder)
	device.ownIsland(across.net)
	device.sidecar.installStorageJoinHolder()
	tracker := device.sidecar.storeTracker()
	tracker.stateLock.Lock()
	tracker.inUse = across.store(across.holder)
	tracker.initialized, tracker.provisional = true, false
	tracker.stateLock.Unlock()
	names := func(step string, want testConfigDevice) {
		t.Helper()
		state := device.sidecar.StorageStatus()
		if state.Mode != string(StorageModeNetwork) || state.HolderId == nil || *state.HolderId != want.sidecarId || state.HolderThis != (want.sidecarId == across.holder.sidecarId) {
			t.Fatalf("%s: the status is %+v, want the holder %s", step, state, want.sidecarId)
		}
	}
	names("held", across.holder)
	across.designate(across.next, across.holder)
	device.ownIsland(across.net)
	names("named and not moved", across.holder)
	if err := device.sidecar.updateStorageStateRecord(func(record *StorageStateRecord) { record.StoreLeft = true }); err != nil {
		t.Fatal(err)
	}
	names("moved", across.next)
}
