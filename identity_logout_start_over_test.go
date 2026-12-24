//go:build !sidecar_http && !sidecar_page && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

// Signing out of a network whose device was started over (identity_logout.go beside identity_start_over.go; owner decisions
// 1175, 1177, 1187): refused while the start over waits for its new device, with nothing lost and nothing counted as saved,
// and once the new device is in place finished by the next start for both devices, whatever cut it short.

package sidecar

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Puts an object into the store this device holds of the world's network. The answer is its path.
func (self *takeBackTestWorld) putStoreObject(t *testing.T) string {
	t.Helper()
	path := "store/" + StorageStoreDirectoryName(self.api.networkId, nil) + "/seg/object"
	file := filepath.Join(self.backend.directory, filepath.FromSlash(path))
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("synthetic"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The folders of sessions on this device, one of the device named with work that stands nowhere else.
func (self *takeBackTestWorld) unsavedFolder(t *testing.T, starts *testHarnessStarts, sidecarId Id) string {
	t.Helper()
	owner := starts.device.workspaceOwners().owner
	owner.Device = workspaceOwnerName(self.instance.currentDocument().InstanceId, sidecarId)
	return starts.unsaved(owner)
}

func (self *takeBackTestWorld) requireUnsavedCount(t *testing.T, starts *testHarnessStarts, sessionCount int) {
	t.Helper()
	work, err := (&harnessUnsavedReading{parent: starts.parent}).read(t.Context(), self.instance, self.api.networkId)
	if err != nil || *work != (SidecarUnsavedWork{SessionCount: sessionCount}) {
		t.Fatalf("the unsaved work %+v, %v; want %d sessions", work, err, sessionCount)
	}
}

// While the start over waits, a sign-out is refused whatever the storage is and whatever the person agreed to, and before it
// is asked about. No start after it finishes a sign-out that never began: the old device's unsaved work still counts, and
// its keys, its files and the storage come back whole.
func TestASignOutIsRefusedWhileAStartOverWaits(t *testing.T) {
	world := newStartedOverTestWorld(t, false)
	object := world.putStoreObject(t)
	starts := newTestHarnessStartsOn(t, world.instance, world.api.networkId)
	folder := world.unsavedFolder(t, starts, world.oldSidecarId)
	world.requireUnsavedCount(t, starts, 1)
	for _, state := range []SidecarLogoutStorageState{SidecarLogoutStorageNone, SidecarLogoutStorageOwn, SidecarLogoutStorageShared, SidecarLogoutStorageUnknown} {
		setTestLogoutStorage(t, &SidecarLogoutStorage{State: state})
		if held, err := world.sidecar.LogoutStorage(t.Context()); held != nil {
			t.Errorf("%s: the storage is asked about: %+v, %v", state, held, err)
		} else {
			requireError(t, err, ErrSidecarStartOverPending)
		}
		for _, args := range []*SidecarLogoutArgs{{}, testLogoutDeletes, testLogoutKeeps} {
			requireError(t, world.sidecar.LogoutWith(t.Context(), args), ErrSidecarStartOverPending)
		}
	}

	world.restart(t)
	document := world.instance.currentDocument()
	if len(document.ErasingNetworks) != 0 || len(document.LeftStores) != 0 || !world.instance.startOverPending(world.api.networkId) {
		t.Fatalf("after the refusals: %+v", document)
	}
	world.requireRetained(t)
	world.requireUnsavedCount(t, starts, 1)
	starts.nextIn(world.instance, otherTestNetworkId)
	starts.holdsItsCommit(folder)
	if err := world.takeBack(t, world.code()); err != nil {
		t.Fatal(err)
	}
	world.requireBack(t)
	readBackend(t, world.backend, object)
}

// The new device is in place and nobody let it in yet, so the old one is still kept here. The process ends right after the
// sign-out's mark. The next start finishes it for both and asks nobody: no key, no file and no session's folder of either
// is left, nothing can be taken back, and only storage that couldn't be read stays, for the person to delete.
func TestASignOutAfterAStartOverIsFinishedByTheNextStart(t *testing.T) {
	for _, c := range []struct {
		name  string
		state SidecarLogoutStorageState
		args  *SidecarLogoutArgs
		keeps bool
	}{
		{name: "own storage", state: SidecarLogoutStorageOwn, args: testLogoutDeletes},
		{name: "storage that can't be read", state: SidecarLogoutStorageUnknown, args: testLogoutKeeps, keeps: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			world := newStartedOverTestWorld(t, true)
			world.install(t)
			networkId, newSidecarId := world.api.networkId, world.sidecar.Identity().SidecarId
			object := world.putStoreObject(t)
			starts := newTestHarnessStartsOn(t, world.instance, networkId)
			folders := []string{world.unsavedFolder(t, starts, world.oldSidecarId), world.unsavedFolder(t, starts, newSidecarId)}
			world.requireUnsavedCount(t, starts, 2)
			setTestLogoutStorage(t, &SidecarLogoutStorage{State: c.state})
			if _, err := world.sidecar.BeginLogout(t.Context(), c.args); err != nil {
				t.Fatal(err)
			}
			world.requireRetained(t)
			// the count stands until the folders go
			world.requireUnsavedCount(t, starts, 2)
			world.close(t)

			world.openWith(t, nil, nil, nil)
			for path := range backendSnapshot(t, world.backend) {
				if strings.Contains(path, networkId.String()) && !(c.keeps && path == object) {
					t.Errorf("%s stayed", path)
				}
			}
			document := world.instance.currentDocument()
			if document.recordsNetwork(networkId) || document.erasesNetwork(networkId) || 0 <= document.retainedNetworkIndex(networkId) ||
				len(world.instance.KeptDevices(networkId)) != 0 {
				t.Errorf("sidecar.json still has the network: %+v", document)
			}
			kept := world.instance.KeptStorage()
			if keeps := slices.ContainsFunc(kept, func(kept SidecarKeptStorage) bool { return kept.NetworkId == networkId }); keeps != c.keeps || c.keeps != (len(kept) != 0) {
				t.Errorf("the storage kept here: %+v", kept)
			}
			if c.keeps {
				readBackend(t, world.backend, object)
			}
			starts.nextIn(world.instance, otherTestNetworkId)
			for _, folder := range folders {
				if starts.stands(folder) {
					t.Errorf("the folder %s stayed", folder)
				}
			}
		})
	}
}
