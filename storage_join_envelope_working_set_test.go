//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

import (
	"runtime"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/sidecartest/heapprobe"
)

// The projection allows existing protobuf extensions and permits each of
// these envelopes. A Genesis extension changes A_0, so the fixture signs its
// base on the extended Genesis. An AuthEntry extension leaves A_n unchanged.
func TestStorageJoinEnvelopeWorkingSet(t *testing.T) {
	const extensionBytes = 6 * 1024 * 1024
	for _, name := range []string{"Signed Genesis", "AuthEntry", "Genesis evidence"} {
		t.Run(name, func(t *testing.T) {
			padding := make([]byte, extensionBytes)
			var world *storageJoinTestWorld
			switch name {
			case "Signed Genesis":
				extension := protowire.AppendBytes(protowire.AppendTag(nil, 100, protowire.BytesType), padding)
				world = newStorageJoinTestWorld(t, extension)
			case "AuthEntry":
				extension := protowire.AppendBytes(protowire.AppendTag(nil, 100, protowire.BytesType), padding)
				world = newStorageJoinTestWorld(t)
				world.store.entries[0] = append(world.store.entries[0], extension...)
			case "Genesis evidence":
				keyId := protowire.AppendBytes(protowire.AppendTag(nil, 3, protowire.BytesType), padding)
				evidence := protowire.AppendBytes(protowire.AppendTag(nil, 5, protowire.BytesType), keyId)
				world = newStorageJoinTestWorld(t, evidence)
			}
			backend, err := NewSidecarOsBackend(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			device := newStorageJoinTestDeviceWithBackend(t, world.net.networkId, world.net.owner,
				&QuotaLimits{Tier: storageTierCommunity}, backend)
			device.holders.serve(world.holder.sidecarId, world.store)
			entry := storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net))
			settings := DefaultSidecarStorageSettings()
			network := world.net.networkId.String()
			heapprobe.Run(t, "store join wire envelope", func() {
				// The old verifier still holds the raw entry passed to Apply
				// and the whole Signed Genesis kept by its log at this point.
				SetTestHooks(&TestHooks{Barrier: func(stage, key string) {
					if stage == "config.apply.before" && key == network {
						heapprobe.Sample()
					}
				}})
				defer SetTestHooks(nil)
				verified, err := device.sidecar.storageJoinRead(t.Context(), world.net.networkId, entry, settings, settings.Device)
				if err != nil || verified == nil || !proto.Equal(verified.state.Pin(), world.net.log.Pin()) {
					t.Fatalf("the extended envelope did not verify: %v", err)
				}
				runtime.KeepAlive(world)
			}, 4*1024*1024)
		})
	}
}
