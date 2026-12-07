//go:build !sidecar_http && !js && !ios_extension

package sidecar

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

func TestLogoutRemovesNativeNetworkDirectory(t *testing.T) {
	backend, directory := newTestOsBackend(t)
	world := newTestEnrollWorldOn(t, backend)
	if err := world.enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.platform.connected.Set(true)
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, 1))
	world.installAuthority(t, nil)

	networkId := world.sidecar.Identity().NetworkId
	networkDir := filepath.Join(directory, networkDirectoryPath(networkId))
	if err := os.MkdirAll(filepath.Join(networkDir, networkScratchName, "empty"), 0o700); err != nil {
		t.Fatal(err)
	}
	neighbor := networkFilePath(NewId(), "untouched")
	putBackendFile(t, backend, neighbor, []byte("neighbor"))

	if err := world.sidecar.Logout(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(networkDir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the network directory still exists or could not be checked: %v", err)
	}
	if got := string(readBackend(t, backend, neighbor)); got != "neighbor" {
		t.Fatalf("the neighboring network changed: %q", got)
	}
	if len(world.instance.Networks()) != 0 {
		t.Fatal("logout retained the network record")
	}
}

func TestOsBackendLogoutSyncsParentWhenNetworkDirectoryIsAlreadyAbsent(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "state")
	var synced []string
	rejectSync := false
	syncDirectory := func(parent *os.File) error {
		synced = append(synced, filepath.Clean(parent.Name()))
		if rejectSync {
			return ErrSidecarStoreFailed
		}
		return syncLogoutDirectory(parent)
	}
	backend, err := newSidecarOsBackend(directory, syncOsDirectory)
	if err != nil {
		t.Fatal(err)
	}
	networkId := NewId()
	if err := backend.removeLogoutNetworkDirectoryWithSync(networkId, syncDirectory); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(synced, []string{directory}) {
		t.Fatalf("syncs with no network parent: %v", synced)
	}

	networkDir := filepath.Join(directory, networkDirectoryPath(networkId))
	putBackendFile(t, backend, networkFilePath(networkId, "kept"), []byte("synthetic"))
	synced = nil
	rejectSync = true
	if err := backend.removeLogoutNetworkDirectoryWithSync(networkId, syncDirectory); !errors.Is(err, ErrSidecarStoreFailed) {
		t.Fatalf("the directory sync fault was lost: %v", err)
	}
	if _, err := os.Lstat(networkDir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the network directory was not removed before the sync: %v", err)
	}
	rejectSync = false
	if err := backend.removeLogoutNetworkDirectoryWithSync(networkId, syncDirectory); err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(directory, networkTreeName)
	if !slices.Equal(synced, []string{parent, parent}) {
		t.Fatalf("the retry did not sync the same network parent: %v", synced)
	}
}

type testLogoutSyncBackend struct {
	*osStoreBackend
	sync func(*os.File) error
}

func (self *testLogoutSyncBackend) removeLogoutNetworkDirectory(networkId Id) error {
	return self.removeLogoutNetworkDirectoryWithSync(networkId, self.sync)
}

func TestOsBackendLogoutRefusesReplacementDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the native directory handles do not allow this rename on Windows")
	}
	for _, test := range []struct {
		name          string
		networkParent bool
	}{
		{name: "network parent", networkParent: true},
		{name: "state directory"},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory := filepath.Join(t.TempDir(), "state")
			backend, err := newSidecarOsBackend(directory, syncOsDirectory)
			if err != nil {
				t.Fatal(err)
			}
			fixture := &testLogoutSyncBackend{osStoreBackend: backend}
			instance := newInstanceOn(t, fixture, newFakeKeyStore())
			if err := instance.Unlock(testPass); err != nil {
				t.Fatal(err)
			}
			networkId := NewId()
			record := SidecarNetworkRecord{
				NetworkId: networkId, ClientId: NewId(), SidecarId: NewId(), ConnectInstanceId: NewId(),
			}
			if err := instance.RecordNetwork(record); err != nil {
				t.Fatal(err)
			}
			networkDirectory := filepath.Join(directory, networkDirectoryPath(networkId))
			pinnedPath := directory
			if test.networkParent {
				putBackendFile(t, backend, networkFilePath(networkId, "old"), []byte("synthetic"))
				pinnedPath = filepath.Dir(networkDirectory)
			}
			original, err := os.Stat(pinnedPath)
			if err != nil {
				t.Fatal(err)
			}
			originalDocument := readBackend(t, backend, stateJsonPath)
			movedPath := pinnedPath + "-original"
			replacementFile := filepath.Join(networkDirectory, "replacement")
			syncCalls := 0
			fixture.sync = func(parent *os.File) error {
				syncCalls++
				if err := os.Rename(pinnedPath, movedPath); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(networkDirectory, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(replacementFile, []byte("untouched"), 0o600); err != nil {
					t.Fatal(err)
				}
				synced, err := parent.Stat()
				if err != nil || !os.SameFile(original, synced) {
					t.Fatalf("the sync did not use the original directory: %v", err)
				}
				return syncLogoutDirectory(parent)
			}

			if err := instance.forgetNetwork(networkId); !errors.Is(err, ErrSidecarStoreFailed) || syncCalls != 1 {
				t.Fatalf("the replaced directory was accepted or the sync was missed: %v (syncs: %d)", err, syncCalls)
			}
			if got, err := os.ReadFile(replacementFile); err != nil || string(got) != "untouched" {
				t.Fatalf("the replacement network changed: %q (%v)", got, err)
			}
			documentDirectory := directory
			if !test.networkParent {
				documentDirectory = movedPath
			}
			if got, err := os.ReadFile(filepath.Join(documentDirectory, stateJsonPath)); err != nil || !bytes.Equal(got, originalDocument) {
				t.Fatalf("logout changed the original state document: %v", err)
			}
			if !slices.Equal(instance.Networks(), []SidecarNetworkRecord{record}) {
				t.Fatal("logout forgot the network after the directory was replaced")
			}
		})
	}
}

func TestOsBackendLogoutDoesNotFollowSymlinks(t *testing.T) {
	for _, test := range []struct {
		name        string
		link        string
		wantRefusal bool
	}{
		{name: "network parent", link: "..", wantRefusal: true},
		{name: "network root", link: "."},
		{name: "nested", link: "alias"},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory := filepath.Join(t.TempDir(), "state")
			backend, err := newSidecarOsBackend(directory, syncOsDirectory)
			if err != nil {
				t.Fatal(err)
			}
			networkId := NewId()
			networkDir := filepath.Join(directory, networkDirectoryPath(networkId))
			unrelated := filepath.Join(directory, "unrelated")
			// For a linked parent, make the redirected path look like the requested network.
			victim := filepath.Join(unrelated, networkId.String(), "keep")
			if err := os.MkdirAll(filepath.Dir(victim), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(victim, []byte("untouched"), 0o600); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(networkDir, test.link)
			if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(unrelated, link); err != nil {
				if runtime.GOOS == "windows" && errors.Is(err, fs.ErrPermission) {
					t.Skipf("symlinks are unavailable: %v", err)
				}
				t.Fatal(err)
			}

			err = backend.removeLogoutNetworkDirectory(networkId)
			if test.wantRefusal {
				if !errors.Is(err, ErrSidecarStoreFailed) {
					t.Fatalf("a linked network parent was accepted: %v", err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if _, err := os.Lstat(networkDir); !errors.Is(err, fs.ErrNotExist) {
					t.Fatalf("the network path still exists or could not be checked: %v", err)
				}
			}
			if got, err := os.ReadFile(victim); err != nil || string(got) != "untouched" {
				t.Fatalf("the symlink target changed: %q (%v)", got, err)
			}
		})
	}
}
