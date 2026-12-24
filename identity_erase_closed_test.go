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
	starts.within(world.instance)
	otherNetworkId := NewId()
	enrollTestNetwork(t, world.instance, otherNetworkId)
	other := (&Sidecar{instance: world.instance, networkId: &otherNetworkId, log: NewNoopLogger()}).workspaceOwners().owner
	own := world.sidecar.workspaceOwners().owner
	mine, earlier, theirs := starts.unsaved(own), starts.unsaved(testEarlierDevice(own)), starts.unsaved(other)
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
		// the state has a place for the folders, so the app's isn't asked
		return EraseSidecarState(t.Context(), &SidecarInstanceArgs{Backend: backend, KeyStore: newFakeKeyStore(), Settings: cheapKeychainSettings()},
			t.TempDir(), networkId, signIn, origin)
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
	// something still works in a folder, and in one of the other network, which holds up nothing
	held, beside := starts.hold(mine), starts.hold(theirs)
	defer beside()
	if err := erase(nil, world.networkId, person, SidecarActConfirmed); !errors.Is(err, ErrSidecarErasePending) || !errors.Is(err, errHarnessFolderHeld) {
		t.Fatalf("an erase while something works in a folder answers %v", err)
	}
	starts.holdsItsCommit(mine)
	held()
	for range 2 {
		if err := erase(nil, world.networkId, person, SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
		world.assertOwn(t, false)
		for _, name := range []string{mine, earlier} {
			if starts.stands(name) || starts.stands(name+harnessWorkspaceLockSuffix) {
				t.Errorf("a session's folder %s of the erased network stayed", name)
			}
		}
		starts.holdsItsCommit(theirs)
	}
	instance := world.reopen(t, nil)
	if networks := instance.Networks(); len(networks) != 1 || networks[0].NetworkId != otherNetworkId {
		t.Errorf("after the erase the state records %v", networks)
	}
}

// A sign-out whose app was killed goes on by itself, though its person may never open the state again: with the mark, all of
// that network goes. Without one, as where the kill came first, nothing does.
func TestGoingOnWithAnEraseThatWasMarked(t *testing.T) {
	world := newTestNetworkEraseWorld(t)
	starts := newTestHarnessStarts(t)
	starts.within(world.instance)
	otherNetworkId := NewId()
	enrollTestNetwork(t, world.instance, otherNetworkId)
	mine := starts.unsaved(world.sidecar.workspaceOwners().owner)
	world.reopen(t, nil).Close()
	resume := func(networkId Id) (bool, error) {
		backend, err := NewSidecarOsBackend(world.directory)
		if err != nil {
			t.Fatal(err)
		}
		return ResumeSidecarStateErase(t.Context(), &SidecarInstanceArgs{Backend: backend, KeyStore: newFakeKeyStore(), Settings: cheapKeychainSettings()}, t.TempDir(), networkId)
	}
	for range 2 {
		if ended, err := resume(world.networkId); ended || err != nil {
			t.Fatalf("with no mark: %t %v", ended, err)
		}
		world.assertOwn(t, true)
		starts.holdsItsCommit(mine)
	}

	// what a kill leaves right after the marks
	instance := world.reopen(t, nil)
	if err := instance.eraseWorkspaces(world.networkId); err != nil {
		t.Fatal(err)
	}
	if err := instance.markNetworkErase(world.networkId, true); err != nil {
		t.Fatal(err)
	}
	instance.Close()
	held := starts.hold(mine)
	if ended, err := resume(world.networkId); !ended || !errors.Is(err, ErrSidecarErasePending) {
		t.Fatalf("while something works in the folder: %t %v", ended, err)
	}
	starts.holdsItsCommit(mine)
	held()
	for range 2 {
		if ended, err := resume(world.networkId); !ended || err != nil {
			t.Fatalf("with the mark: %t %v", ended, err)
		}
		world.assertOwn(t, false)
		if starts.stands(mine) {
			t.Error("a session's folder of the ended network stayed")
		}
	}
	if ended, err := resume(otherNetworkId); ended || err != nil {
		t.Fatalf("another network: %t %v", ended, err)
	}
}
