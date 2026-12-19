//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

import "testing"

func TestStorageJoinPublicationKeepsSelectionLocked(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	device := newStorageJoinTestDevice(t, world.net.networkId, world.net.owner)
	device.ownIsland(world.net)
	device.holders.serve(world.holder.sidecarId, world.store)
	device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net)))
	if status := device.pass(); status.Joined == nil {
		t.Fatalf("the test store did not join: %+v", status)
	}
	sidecar := device.restart()
	if err := device.followJoinedStore(sidecar); err != nil {
		t.Fatal(err)
	}
	follower := sidecar.ConfigFollower()
	client := follower.Client()
	if client == nil {
		t.Fatal("the test follower did not stand on the saved join")
	}
	client.callbacks = NewCallbackList[SidecarAuthorityEntryFunction]()
	client.args = &ConfigClientArgs{NetworkId: world.net.networkId}
	anchor, err := sidecar.joinedStorageAnchor(sidecar.CurrentStore().Ref())
	if err != nil || anchor == nil {
		t.Fatalf("the test join has no retained proof: %v", err)
	}
	tracker := sidecar.storeTracker()
	checked := map[string]bool{}
	SetTestHooks(&TestHooks{Barrier: func(name, key string) {
		if name != "storage_join.authority.before_publish" && name != "storage_join.restore.before_publish" {
			return
		}
		checked[name] = true
		if tracker.notifyLock.TryLock() {
			tracker.notifyLock.Unlock()
			t.Errorf("a selection change could pass between verification and %s", name)
		}
	}})
	t.Cleanup(func() { SetTestHooks(nil) })
	remove, err := follower.installJoinedAuthority(anchor, client)
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	sidecar.restoreSelectedStorageJoin()
	if !checked["storage_join.authority.before_publish"] || !checked["storage_join.restore.before_publish"] ||
		sidecar.authority() == nil || sidecar.StoreJoinStatus().Joined == nil {
		t.Fatal("the joined authority and status did not pass the guarded publication points")
	}
}
