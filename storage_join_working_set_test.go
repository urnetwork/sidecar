//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

import (
	"fmt"
	"runtime"
	"testing"

	"github.com/urnetwork/sidecar/sidecartest/heapprobe"
)

func TestStorageJoinPageWorkingSet(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	for i := 0; i < 40; i++ {
		device := world.net.device(fmt.Sprintf("store join page %d", i), world.net.ownerMemberId)
		world.net.admitDevice(world.net.owner, device, 0)
	}
	entry := storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net))
	settings := DefaultSidecarStorageSettings()
	device := newStorageJoinTestDevice(t, world.net.networkId, world.net.owner)
	// Each page carries an unused row block so the probe isolates response retention from the log's own state.
	world.store.pageSize, world.store.padding, world.store.sample = 1, 256*1024, heapprobe.Sample
	device.holders.serve(world.holder.sidecarId, world.store)
	heapprobe.Run(t, "store join projection pages", func() {
		if verified, err := device.sidecar.storageJoinRead(t.Context(), world.net.networkId, entry, settings, settings.Device); verified == nil || err != nil {
			t.Fatalf("the paged join did not verify: %v", err)
		}
		runtime.KeepAlive(world)
	}, 4*1024*1024)
}
