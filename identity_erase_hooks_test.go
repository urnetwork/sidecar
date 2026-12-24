//go:build sidecar_testhooks && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

package sidecar

import (
	"errors"
	"testing"
)

// An enrollment stopped right before its record, its device bound and its keys written, while another Sidecar of the
// same instance erases the deleted account's network to the end: nothing marks the network any more, and still no record
// is written for the keys that are gone. The enrollment fails and leaves nothing.
func TestAnEraseWhileAnotherSidecarEnrollsLeavesNoRecord(t *testing.T) {
	for name, enroll := range map[string]func(world *testEnrollWorld) error{
		"an auth key": func(world *testEnrollWorld) error { return world.enroll(t.Context()) },
		"a pairing": func(world *testEnrollWorld) error {
			return world.sidecar.Pair(t.Context(), testPairChildToken(world.api.networkId, NewId(), true))
		},
	} {
		t.Run(name, func(t *testing.T) {
			world := newTestEnrollWorld(t)
			networkId := world.api.networkId
			other := newTestRunningSidecar(t, world.instance, nil, testSidecarSettings(newTestSidecarPlatform()))
			erased := false
			SetTestHooks(&TestHooks{Barrier: func(name string, key string) {
				if name != "keys.record_network.before" || key != networkId.String() || erased {
					return
				}
				erased = true
				if _, err := world.instance.keychainFor(networkId); err != nil {
					t.Errorf("the keys before the erase: %v", err)
				}
				if err := other.EraseDeletedNetwork(t.Context(), networkId, SidecarActConfirmed, false); err != nil {
					t.Errorf("the erase: %v", err)
				}
				if world.instance.networkErasePending(networkId) {
					t.Error("the erase left its mark")
				}
			}})
			t.Cleanup(func() { SetTestHooks(nil) })
			if err := enroll(world); !errors.Is(err, ErrSidecarNoIdentity) {
				t.Fatalf("the enrollment: %v", err)
			}
			if !erased {
				t.Fatal("the enrollment never came to its record")
			}
			if records := world.instance.Networks(); len(records) != 0 {
				t.Errorf("recorded %+v", records)
			}
			if left, err := world.backend.List(networkDirectoryPath(networkId) + "/"); err != nil || len(left) != 0 {
				t.Errorf("left %v, %v", left, err)
			}
		})
	}
}
