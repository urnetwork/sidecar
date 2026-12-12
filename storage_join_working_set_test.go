//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

import (
	"fmt"
	"runtime"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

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
	world.store.pageSize, world.store.padding, world.store.sample = 1, make([]byte, 256*1024), heapprobe.Sample
	device.holders.serve(world.holder.sidecarId, world.store)
	heapprobe.Run(t, "store join projection pages", func() {
		if verified, err := device.sidecar.storageJoinRead(t.Context(), world.net.networkId, entry, settings, settings.Device); verified == nil || err != nil {
			t.Fatalf("the paged join did not verify: %v", err)
		}
		runtime.KeepAlive(world)
	}, 4*1024*1024)
}

// Two legal signed bases can carry more than 4 MiB of decoded rows in one
// reply, even when the policy they encode is small. The prior page decoder
// held both raw rows in RAM during verification. Only the file-backed store
// and the joining verifier are exercised after the measurement starts.
func TestStorageJoinSignedRowsWorkingSet(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	const rowsByteCount = 3 * 1024 * 1024
	for variant := byte(0); variant < 2; variant++ {
		state := world.net.log.State()
		rows, err := proto.Marshal(state.Rows())
		if err != nil {
			t.Fatal(err)
		}
		extension := make([]byte, rowsByteCount)
		extension[0] = variant
		rows = protowire.AppendBytes(protowire.AppendTag(rows, 100, protowire.BytesType), extension)
		base := world.net.baseOverRows(world.net.owner, rows, state.n, state.Base().GetConfigVersion()+1, state.threshold)
		if verdict := world.net.push(base); !verdict.Accepted() {
			t.Fatalf("the signed fixture base was refused: %v", verdict.Refusal)
		}
	}
	world.store.publish(world.net)
	backend, err := NewSidecarOsBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	device := newStorageJoinTestDeviceWithBackend(t, world.net.networkId, world.net.owner,
		&QuotaLimits{Tier: storageTierCommunity}, backend)
	device.holders.serve(world.holder.sidecarId, world.store)
	entry := storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net))
	settings := DefaultSidecarStorageSettings()
	heapprobe.Run(t, "store join signed base rows", func() {
		verified, err := device.sidecar.storageJoinRead(t.Context(), world.net.networkId, entry, settings, settings.Device)
		if err != nil || verified == nil || !proto.Equal(verified.state.Pin(), world.net.log.Pin()) {
			t.Fatalf("the large signed bases did not verify: %v", err)
		}
		runtime.KeepAlive(world)
	}, 4*1024*1024)
}
