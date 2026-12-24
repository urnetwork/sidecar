//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

// The folders of a device whose keys were lost, through the start over of its network and the way back (identity_start_over.go,
// identity_start_over_back.go; owner decisions 1175, 1177). The installation keeps its id when it loses its unlock key, so
// its folders name it as before.

package sidecar

import "testing"

// The unlock key of the whole installation is lost. The old device's folders stay, saved or not, through the start over and
// the new device's login, and are its own again once the person took that back. What the new device's agents hadn't saved
// stays too, though its storage goes.
func TestHarnessStartOverTakenBackKeepsUnsavedWork(t *testing.T) {
	backend, keyStore := NewSidecarMemoryBackend(), newFakeKeyStore()
	first := newInstanceOn(t, backend, keyStore)
	if err := first.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	world := newLostKeyTestWorld(t, first)
	networkId := world.records[0].NetworkId
	starts := newTestHarnessStartsOn(t, first, networkId)
	old := starts.device.workspaceOwners().owner
	unsaved, saved := starts.unsaved(old), starts.leftover(old)
	first.Close()
	keyStore.lose()

	second := newInstanceOn(t, backend, keyStore)
	requireError(t, second.Unlock(nil), ErrSidecarKeystoreLost)
	requireKept := func(when string) {
		t.Helper()
		starts.nextIn(second, networkId)
		if starts.holdsItsCommit(unsaved); !starts.stands(saved) {
			t.Errorf("%s a folder of the old device went", when)
		}
	}
	if err := world.startOver(second, 0); err != nil {
		t.Fatal(err)
	}
	requireKept("before the new device's login")
	world.enrollNew(t, second, 0)
	requireKept("after the new device's login")
	now := (&Sidecar{instance: second, networkId: &networkId, log: NewNoopLogger()}).workspaceOwners().owner
	if now.Instance != old.Instance || now.Network != old.Network || now.Device == old.Device {
		t.Fatalf("the new device is %+v, the old one was %+v", now, old)
	}
	current := starts.unsaved(now)

	if err := world.takeBack(second, 0, &SidecarKeptDeviceSecret{RecoveryWords: world.words[0]}); err != nil {
		t.Fatal(err)
	}
	if back := (&Sidecar{instance: second, networkId: &networkId, log: NewNoopLogger()}).workspaceOwners().owner; back != old {
		t.Fatalf("the device that came back is %+v, the old one was %+v", back, old)
	}
	starts.nextIn(second, networkId)
	starts.holdsItsCommit(unsaved)
	starts.holdsItsCommit(current)
}
