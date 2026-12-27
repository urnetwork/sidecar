//go:build !sidecar_http && !js && !ios_extension

package sidecar

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// What earlier sign-ins left goes whole by the person's yes: every network of the state, whoever's it is, the storage a
// sign-out kept and the folders of its sessions included. No key store is asked, a failure holds up no other network and is
// gone on with, and until all of it is gone the state says that something is left.
func TestErasingAllThatEarlierSignInsLeft(t *testing.T) {
	world := newTestNetworkEraseWorld(t)
	starts := newTestHarnessStarts(t)
	starts.within(world.instance)
	otherNetworkId, keptNetworkId := NewId(), NewId()
	enrollTestNetwork(t, world.instance, otherNetworkId)
	mine := starts.unsaved(world.sidecar.workspaceOwners().owner)
	theirs := starts.unsaved((&Sidecar{instance: world.instance, networkId: &otherNetworkId, log: NewNoopLogger()}).workspaceOwners().owner)
	object := filepath.Join(world.directory, storeTreeName, keptNetworkId.String(), "seg", "object")
	if err := errors.Join(os.MkdirAll(filepath.Dir(object), 0o700), os.WriteFile(object, make([]byte, 11), 0o600)); err != nil {
		t.Fatal(err)
	}
	func() {
		world.instance.operationLock.Lock()
		defer world.instance.operationLock.Unlock()
		if err := world.instance.editDocumentWithLock(func(document *sidecarStateDocument) error {
			for i := range document.NetworkRecords {
				document.NetworkRecords[i].MemberId = NewId()
				if document.NetworkRecords[i].NetworkId == otherNetworkId {
					document.NetworkRecords[i].NetworkName = "harbor"
				}
			}
			document.LeftStores = append(document.LeftStores, sidecarLeftStores{NetworkId: keptNetworkId, Kept: true, NetworkName: "quay"})
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}()
	world.reopen(t, nil).Close()

	args := func(wrap func(backend *osStoreBackend) SidecarStoreBackend) *SidecarInstanceArgs {
		backend, err := NewSidecarOsBackend(world.directory)
		if err != nil {
			t.Fatal(err)
		}
		if wrap != nil {
			backend = wrap(backend.(*osStoreBackend))
		}
		return &SidecarInstanceArgs{Backend: backend, Settings: cheapKeychainSettings()}
	}
	left := func() SidecarStateLeft {
		t.Helper()
		left, err := SidecarStateLeftOf(args(nil))
		if err != nil {
			t.Fatal(err)
		}
		return left
	}
	if left := left(); !left.Some || left.ByteCount < 11 || time.Since(left.ChangedAt) > time.Hour {
		t.Fatalf("before the erase: %+v", left)
	}
	all := []Id{world.networkId, otherNetworkId, keptNetworkId}
	named := map[Id]SidecarNetworkLeft{}
	for _, network := range left().Networks {
		named[network.NetworkId] = network
	}
	if other, kept := named[otherNetworkId], named[keptNetworkId]; len(named) != len(all) || !named[world.networkId].Enrolled ||
		other.NetworkName != "harbor" || !other.Enrolled || kept.NetworkName != "quay" || kept.Enrolled || kept.ByteCount != 11 {
		t.Fatalf("the question would name %+v", named)
	}
	for _, networkIds := range [][]Id{nil, {}} {
		if err := EraseSidecarStateLeft(t.Context(), args(nil), "", networkIds, SidecarActConfirmed); !errors.Is(err, ErrSidecarEraseUnnamed) {
			t.Fatalf("an erase that names no network answers %v", err)
		}
	}
	for _, origin := range []SidecarActOrigin{SidecarActUnconfirmed, SidecarActMcp, SidecarActHook} {
		if err := EraseSidecarStateLeft(t.Context(), args(nil), "", all, origin); !errors.Is(err, ErrSidecarActMode) {
			t.Fatalf("an erase from %v answers %v", origin, err)
		}
	}
	world.assertOwn(t, true)
	starts.holdsItsCommit(mine)

	failing := func(backend *osStoreBackend) SidecarStoreBackend {
		return &testNetworkEraseFailingBackend{osStoreBackend: backend}
	}
	if err := EraseSidecarStateLeft(t.Context(), args(failing), "", all, SidecarActConfirmed); !errors.Is(err, ErrSidecarErasePending) {
		t.Fatalf("an erase that could not finish answers %v", err)
	}
	for _, networkId := range []Id{world.networkId, otherNetworkId} {
		if world.exists(t, keychainWrapPath(networkId)) {
			t.Error("a key stayed after an erase that could not finish")
		}
	}
	if left := left(); !left.Some {
		t.Fatal("an erase that could not finish says that nothing is left")
	}
	for range 2 {
		if err := EraseSidecarStateLeft(t.Context(), args(nil), "", all, SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
		world.assertOwn(t, false)
		if left := left(); left.Some || left.Networks != nil || left.ByteCount != 0 || !left.ChangedAt.IsZero() {
			t.Fatalf("after the erase: %+v", left)
		}
		if _, err := os.Lstat(object); !os.IsNotExist(err) {
			t.Fatalf("the storage a sign-out kept: %v", err)
		}
		for _, name := range []string{mine, theirs} {
			if starts.stands(name) {
				t.Errorf("a session's folder %s stayed", name)
			}
		}
	}
}

// A state that nothing can read still says that it is there, and goes by the same yes: of every network, since nothing
// says whose it is.
func TestErasingAStateThatCannotBeRead(t *testing.T) {
	world := newTestNetworkEraseWorld(t)
	world.instance.Close()
	if err := os.WriteFile(filepath.Join(world.directory, stateJsonPath), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	const beside = "of-no-network"
	if err := os.WriteFile(filepath.Join(world.directory, beside), []byte(beside), 0o600); err != nil {
		t.Fatal(err)
	}
	args := func() *SidecarInstanceArgs {
		backend, err := NewSidecarOsBackend(world.directory)
		if err != nil {
			t.Fatal(err)
		}
		return &SidecarInstanceArgs{Backend: backend, Settings: cheapKeychainSettings()}
	}
	if left, err := SidecarStateLeftOf(args()); err != nil || !left.Some {
		t.Fatalf("before the erase: %+v, %v", left, err)
	}
	if err := EraseSidecarStateLeft(t.Context(), args(), "", nil, SidecarActUnconfirmed); !errors.Is(err, ErrSidecarActMode) {
		t.Fatalf("without the yes: %v", err)
	}
	if err := EraseSidecarStateLeft(t.Context(), args(), "", []Id{world.networkId}, SidecarActConfirmed); !errors.Is(err, ErrSidecarEraseUnnamed) {
		t.Fatalf("a network named of a state that names none: %v", err)
	}
	if err := EraseSidecarStateLeft(t.Context(), args(), "", nil, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if left, err := SidecarStateLeftOf(args()); err != nil || left.Some {
		t.Fatalf("after the erase: %+v, %v", left, err)
	}
	// nothing says which networks these were, and the question says that what every earlier sign-in left goes
	for _, path := range append(slices.Clone(world.own), world.other...) {
		if world.exists(t, path) || world.exists(t, filepath.ToSlash(filepath.Dir(path))) {
			t.Errorf("%s stayed, or its folder", path)
		}
	}
	if world.exists(t, keychainWrapPath(world.networkId)) {
		t.Error("a key stayed")
	}
	if !world.exists(t, beside) {
		t.Error("a file that is kept for no network went too")
	}
}

// A computer's instance by its name: nothing is made where nothing is, and a daemon that has it keeps it whole.
func TestErasingWhatAComputersInstanceKeeps(t *testing.T) {
	home := t.TempDir()
	for _, name := range []string{"HOME", "XDG_STATE_HOME", "LOCALAPPDATA", "USERPROFILE"} {
		t.Setenv(name, home)
	}
	const name = "left"
	directory, err := SidecarStateDirectory(name)
	if err != nil {
		t.Fatal(err)
	}
	requireLeft := func(want bool) {
		t.Helper()
		if left, err := SidecarInstanceLeft(name); err != nil || left.Some != want {
			t.Fatalf("left %+v, %v", left, err)
		}
	}
	requireLeft(false)
	if err := EraseSidecarInstanceLeft(t.Context(), name, []Id{testNetworkId}, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(directory); !os.IsNotExist(err) {
		t.Fatalf("the question made the state: %v", err)
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	backend, err := newSidecarOsBackend(directory, syncOsDirectory)
	if err != nil {
		t.Fatal(err)
	}
	instance := newInstanceOn(t, backend, newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	requireLeft(true)
	lock, err := acquireDaemonLock(directory)
	if err != nil {
		t.Fatal(err)
	}
	if err := EraseSidecarInstanceLeft(t.Context(), name, []Id{testNetworkId}, SidecarActConfirmed); !errors.Is(err, ErrDaemonRunning) {
		t.Fatalf("while a daemon has it: %v", err)
	}
	if left, err := SidecarInstanceLeft(name); !errors.Is(err, ErrDaemonRunning) || left.Some {
		t.Fatalf("while a daemon has it: %+v, %v", left, err)
	}
	instance.Close()
	lock.Close()
	if err := EraseSidecarInstanceLeft(t.Context(), name, []Id{testNetworkId}, SidecarActMcp); !errors.Is(err, ErrSidecarActMode) {
		t.Fatalf("without the person's yes: %v", err)
	}
	requireLeft(true)
	if err := EraseSidecarInstanceLeft(t.Context(), name, []Id{testNetworkId}, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	requireLeft(false)
}

// A yes about one network leaves every other as it was, such as that of the person's ur in the terminal: its keys, its
// storage and its sessions' folders.
func TestErasingWhatASignInLeftTakesTheChosenNetworkAlone(t *testing.T) {
	world := newTestNetworkEraseWorld(t)
	starts := newTestHarnessStarts(t)
	starts.within(world.instance)
	otherNetworkId := NewId()
	enrollTestNetwork(t, world.instance, otherNetworkId)
	mine := starts.unsaved(world.sidecar.workspaceOwners().owner)
	theirs := starts.unsaved((&Sidecar{instance: world.instance, networkId: &otherNetworkId, log: NewNoopLogger()}).workspaceOwners().owner)
	world.reopen(t, nil).Close()
	args := func() *SidecarInstanceArgs {
		backend, err := NewSidecarOsBackend(world.directory)
		if err != nil {
			t.Fatal(err)
		}
		return &SidecarInstanceArgs{Backend: backend, Settings: cheapKeychainSettings()}
	}
	for range 2 {
		if err := EraseSidecarStateLeft(t.Context(), args(), "", []Id{otherNetworkId}, SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
		world.assertOwn(t, true)
		starts.holdsItsCommit(mine)
		if world.exists(t, keychainWrapPath(otherNetworkId)) || starts.stands(theirs) {
			t.Error("something of the chosen network stayed")
		}
		if left, err := SidecarStateLeftOf(args()); err != nil || len(left.Networks) != 1 || left.Networks[0].NetworkId != world.networkId || !left.Networks[0].Enrolled {
			t.Fatalf("after the erase of one: %+v, %v", left, err)
		}
	}
}
