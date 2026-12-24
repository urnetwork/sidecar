//go:build !sidecar_http && !js && !ios_extension

package sidecar

import (
	"errors"
	"testing"
)

// A phone's person was signed out by the deletion, so no Sidecar runs. Their erase takes the network's files and the
// folders its sessions worked in, with what isn't saved, though the key store is another by now and opens nothing. Another
// network's files and folders stay, and a second erase finds nothing to do.
func TestErasingAStateThatNobodyHasOpen(t *testing.T) {
	world := newTestNetworkEraseWorld(t)
	starts := newTestHarnessStarts(t)
	otherNetworkId := NewId()
	enrollTestNetwork(t, world.instance, otherNetworkId)
	other := (&Sidecar{instance: world.instance, networkId: &otherNetworkId, log: NewNoopLogger()}).workspaceOwners().owner
	mine, theirs := starts.unsaved(world.sidecar.workspaceOwners().owner), starts.unsaved(other)
	world.reopen(t, nil).Close()

	erase := func(wrap func(backend *osStoreBackend) SidecarStoreBackend, networkId Id, origin SidecarActOrigin) error {
		backend, err := NewSidecarOsBackend(world.directory)
		if err != nil {
			t.Fatal(err)
		}
		if wrap != nil {
			backend = wrap(backend.(*osStoreBackend))
		}
		return EraseSidecarState(t.Context(), &SidecarInstanceArgs{Backend: backend, KeyStore: newFakeKeyStore(), Settings: cheapKeychainSettings()},
			starts.parent, networkId, origin)
	}
	for _, origin := range []SidecarActOrigin{SidecarActUnconfirmed, SidecarActMcp, SidecarActHook} {
		if err := erase(nil, world.networkId, origin); !errors.Is(err, ErrSidecarActMode) {
			t.Fatalf("an erase from %v answers %v", origin, err)
		}
	}
	if err := erase(nil, Id{}, SidecarActConfirmed); !errors.Is(err, ErrSidecarEraseOtherNetwork) {
		t.Fatalf("an erase of no network answers %v", err)
	}
	if err := erase(nil, NewId(), SidecarActConfirmed); err != nil {
		t.Fatalf("an erase of a network this state never held: %v", err)
	}
	world.assertOwn(t, true)
	starts.holdsItsCommit(mine)

	failing := func(backend *osStoreBackend) SidecarStoreBackend {
		return &testNetworkEraseFailingBackend{osStoreBackend: backend}
	}
	if err := erase(failing, world.networkId, SidecarActConfirmed); !errors.Is(err, ErrSidecarErasePending) {
		t.Fatalf("an erase that could not finish answers %v", err)
	}
	if world.exists(t, keychainWrapPath(world.networkId)) {
		t.Error("the key stayed after an erase that could not finish")
	}
	for range 2 {
		if err := erase(nil, world.networkId, SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
		world.assertOwn(t, false)
		if starts.stands(mine) || starts.stands(mine+harnessWorkspaceLockSuffix) {
			t.Error("a session's folder of the erased network stayed")
		}
		starts.holdsItsCommit(theirs)
	}
	instance := world.reopen(t, nil)
	if networks := instance.Networks(); len(networks) != 1 || networks[0].NetworkId != otherNetworkId {
		t.Errorf("after the erase the state records %v", networks)
	}
}
