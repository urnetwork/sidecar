//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// The ask for the network's storage back (storage_migrate_keep_access.go).

import (
	"errors"
	"net/http"
	"testing"
)

// The store is counted at its holder, which this device may still take for away from when it last needed it: the ask dials
// the holder again. One that is back is found, and one that is still away is said to be.
func TestStoreRemovalAsksTheStoresHolderAgain(t *testing.T) {
	_, client := newTestConfigRollback(t)
	holder := newStorageCurrentRemoteTestHolder(t, http.NotFoundHandler())
	holder.goAway()
	// a clock whose timers never fire: no redial but the ask's own
	clock := &evsSubscribeLoopClock{evsTestClock: newEvsTestClock()}
	device := newStorageCurrentRemoteTestDevice(t, holder, clock)
	if handle := device.CurrentStore(); handle.Err() != nil {
		t.Fatal(handle.Err())
	}
	device.configFollower.Store(&SidecarConfigFollower{sidecar: device, client: client, state: NewMonitorValue(SidecarConfigFollowerStanding)})
	away := func() bool {
		t.Helper()
		migration, err := device.ProposeStoreRemoval(t.Context(), SidecarActConfirmed)
		if err == nil {
			t.Fatalf("a device that keeps no store takes the network's: %+v", migration)
		}
		var refused *StorageRefusalError
		return errors.As(err, &refused) && refused.Message == storageRemovalRefusedAway
	}
	if !away() {
		t.Fatal("the ask does not say that the store's holder is away")
	}
	holder.comeBack()
	if device.StorageStatus().HolderReachable {
		t.Fatal("the holder reads reachable before anybody asked it again")
	}
	if away() || !device.StorageStatus().HolderReachable {
		t.Fatal("the ask did not find the holder that is back")
	}
}
