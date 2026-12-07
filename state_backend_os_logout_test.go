//go:build !sidecar_http && !js && !ios_extension

package sidecar

import (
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
	backend, err := newSidecarOsBackend(directory, func(parent string) error {
		synced = append(synced, parent)
		if rejectSync {
			return ErrSidecarStoreFailed
		}
		return syncOsDirectory(parent)
	})
	if err != nil {
		t.Fatal(err)
	}
	networkId := NewId()
	synced = nil
	if err := backend.removeLogoutNetworkDirectory(networkId); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(synced, []string{directory}) {
		t.Fatalf("syncs with no network parent: %v", synced)
	}

	networkDir := filepath.Join(directory, networkDirectoryPath(networkId))
	putBackendFile(t, backend, networkFilePath(networkId, "kept"), []byte("synthetic"))
	synced = nil
	rejectSync = true
	if err := backend.removeLogoutNetworkDirectory(networkId); !errors.Is(err, ErrSidecarStoreFailed) {
		t.Fatalf("the directory sync fault was lost: %v", err)
	}
	if _, err := os.Lstat(networkDir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the network directory was not removed before the sync: %v", err)
	}
	rejectSync = false
	if err := backend.removeLogoutNetworkDirectory(networkId); err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(directory, networkTreeName)
	if !slices.Equal(synced, []string{parent, parent}) {
		t.Fatalf("the retry did not sync the same network parent: %v", synced)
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
