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
	memberId, colleagueId := NewId(), NewId()
	func() {
		world.instance.operationLock.Lock()
		defer world.instance.operationLock.Unlock()
		if err := world.instance.editDocumentWithLock(func(document *sidecarStateDocument) error {
			for i := range document.NetworkRecords {
				document.NetworkRecords[i].MemberId = memberId
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}()
	world.reopen(t, nil).Close()

	person := SidecarSignIn{MemberId: memberId, ClientId: NewId()}
	erase := func(wrap func(backend *osStoreBackend) SidecarStoreBackend, networkId Id, signIn SidecarSignIn, origin SidecarActOrigin) error {
		backend, err := NewSidecarOsBackend(world.directory)
		if err != nil {
			t.Fatal(err)
		}
		if wrap != nil {
			backend = wrap(backend.(*osStoreBackend))
		}
		return EraseSidecarState(t.Context(), &SidecarInstanceArgs{Backend: backend, KeyStore: newFakeKeyStore(), Settings: cheapKeychainSettings()},
			starts.parent, networkId, signIn, origin)
	}
	for _, origin := range []SidecarActOrigin{SidecarActUnconfirmed, SidecarActMcp, SidecarActHook} {
		if err := erase(nil, world.networkId, person, origin); !errors.Is(err, ErrSidecarActMode) {
			t.Fatalf("an erase from %v answers %v", origin, err)
		}
	}
	if err := erase(nil, Id{}, person, SidecarActConfirmed); !errors.Is(err, ErrSidecarEraseOtherNetwork) {
		t.Fatalf("an erase of no network answers %v", err)
	}
	if err := erase(nil, NewId(), person, SidecarActConfirmed); err != nil {
		t.Fatalf("an erase of a network this state never held: %v", err)
	}
	for _, other := range []SidecarSignIn{{MemberId: colleagueId}, {ClientId: person.ClientId}, {}} {
		if err := erase(nil, world.networkId, other, SidecarActConfirmed); !errors.Is(err, ErrSidecarOtherMember) {
			t.Fatalf("an erase for %v of another member's sidecar answers %v", other, err)
		}
	}
	world.assertOwn(t, true)
	starts.holdsItsCommit(mine)

	failing := func(backend *osStoreBackend) SidecarStoreBackend {
		return &testNetworkEraseFailingBackend{osStoreBackend: backend}
	}
	if err := erase(failing, world.networkId, person, SidecarActConfirmed); !errors.Is(err, ErrSidecarErasePending) {
		t.Fatalf("an erase that could not finish answers %v", err)
	}
	if world.exists(t, keychainWrapPath(world.networkId)) {
		t.Error("the key stayed after an erase that could not finish")
	}
	for range 2 {
		if err := erase(nil, world.networkId, person, SidecarActConfirmed); err != nil {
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
