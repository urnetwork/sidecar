//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// A desktop's normal Git mount contains ordinary Git files beside its sealed
// mirror. Rotating the keychain must keep both usable and retire the old key.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"testing/iotest"
)

// Rotates an on-disk keychain with an actual Git mount and sealed EVS data.
func TestRotateKeychainKeepsNativeGitMount(t *testing.T) {
	state := t.TempDir()
	backend, err := NewSidecarOsBackend(state)
	if err != nil {
		t.Fatal(err)
	}
	keyStore := newFakeKeyStore()
	instance := newInstanceOn(t, backend, keyStore)
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	store := storeOf(t, instance, testNetworkId, evsComponentName)
	test := newEvsTestClient(t, http.NotFoundHandler(), store)
	mounts, err := NewEvsMounts(test.client, state, evsTestGitRunner(t))
	if err != nil {
		t.Fatal(err)
	}
	repoId := evsTestId("mounted repo at rotation")
	if _, err := test.client.Repo(repoId).Mount(t.Context(), &EvsMountArgs{}); err != nil {
		t.Fatal(err)
	}
	mount, ok := mounts.Get(repoId)
	if !ok {
		t.Fatal("the native repo never mounted")
	}
	mountRecord := evsMountDirectory + repoId.String()
	beforeRecord, err := readStoreFile(store, mountRecord)
	if err != nil {
		t.Fatal(err)
	}
	plaintext := map[string][]byte{}
	for _, path := range []string{filepath.Join(mount.BareDir, "HEAD"), filepath.Join(mount.HooksDir, "pre-receive")} {
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		plaintext[path] = content
	}
	secret := []byte("synthetic sealed mirror data")
	writeStoreFile(t, store, "rotation-fixture", secret)
	gitPath := "git/" + EvsKeyId(repoId) + ".git"
	gitStore, err := instance.Store(&testNetworkId).Directory(gitPath, evsComponentName)
	if err != nil {
		t.Fatal(err)
	}
	writeStoreFile(t, gitStore, "sealed-fixture", secret)
	opened, err := instance.keychainFor(testNetworkId)
	if err != nil {
		t.Fatal(err)
	}
	oldKey, err := deriveLocalKey(opened.generationRoots[opened.currentGeneration], evsComponentName)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(oldKey)
	oldItems := keyStore.snapshot()

	if err := instance.RotateKeychain(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if pending, err := instance.RotationPending(); err != nil || pending {
		t.Fatalf("the keychain did not finish rotation: %v", err)
	}
	for path, before := range plaintext {
		after, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatalf("rotation changed a native Git file: %v", err)
		}
	}
	for item := range oldItems {
		if _, found := keyStore.snapshot()[item]; found {
			t.Fatal("rotation retained the old unlock item")
		}
	}
	requireStoreFile(t, store, "rotation-fixture", secret)
	requireStoreFile(t, store, mountRecord, beforeRecord)
	requireStoreFile(t, gitStore, "sealed-fixture", secret)
	writeStoreFile(t, store, "after-rotation", secret)
	for _, path := range []string{evsComponentName + "/" + mountRecord, evsComponentName + "/rotation-fixture", gitPath + "/sealed-fixture", evsComponentName + "/after-rotation"} {
		sealed := readBackend(t, backend, networkFilePath(testNetworkId, path))
		if _, err := openTestFile(sealed, oldKey, path); !errors.Is(err, ErrSidecarStoreFailed) {
			t.Fatalf("the previous root did not refuse the newly sealed data: %v", err)
		}
	}
}

// A failed sealed-file read still leaves rotation pending and keeps its
// previous unlock item, including for an unknown path beside Git's mounts.
func TestRotateKeychainRefusesMalformedFilesBesideNativeGitMount(t *testing.T) {
	for _, malformed := range []struct {
		name   string
		path   string
		wire   []byte
		failed bool
	}{
		{name: "sealed component", path: "evs/mirror/unreadable", wire: []byte("an invalid seal header")},
		{name: "unknown Git path", path: "git/unknown/HEAD", wire: []byte("an invalid seal header")},
		{name: "sealed header in a mount", path: "git/" + EvsKeyId(evsTestId("mounted repo")) + ".git/sealed", wire: []byte(sealMagic + " followed by an invalid seal header")},
		{name: "torn header in a mount", path: "git/" + EvsKeyId(evsTestId("mounted repo")) + ".git/torn", wire: []byte(sealMagic[:3])},
		{name: "read error in a mount", path: "git/" + EvsKeyId(evsTestId("mounted repo")) + ".git/unreadable", wire: []byte("unreadable"), failed: true},
	} {
		t.Run(malformed.name, func(t *testing.T) {
			state := t.TempDir()
			backend, err := NewSidecarOsBackend(state)
			if err != nil {
				t.Fatal(err)
			}
			keyStore := newFakeKeyStore()
			instance := newInstanceOn(t, backend, keyStore)
			if err := instance.Unlock(nil); err != nil {
				t.Fatal(err)
			}
			enrollTestNetwork(t, instance, testNetworkId)
			oldItems := keyStore.snapshot()
			path := filepath.Join(state, filepath.FromSlash(networkFilePath(testNetworkId, malformed.path)))
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, malformed.wire, 0o600); err != nil {
				t.Fatal(err)
			}
			if malformed.failed {
				instance.backend = &nativeGitReadFailure{SidecarStoreBackend: backend, path: networkFilePath(testNetworkId, malformed.path)}
			}
			requireError(t, instance.RotateKeychain(context.Background(), nil), ErrSidecarStoreFailed)
			if pending, err := instance.RotationPending(); err != nil || !pending {
				t.Fatalf("the malformed file did not leave rotation pending: %v", err)
			}
			for item := range oldItems {
				if _, found := keyStore.snapshot()[item]; !found {
					t.Fatal("rotation dropped the old unlock item with an unreadable file")
				}
			}
		})
	}
}

// A filesystem fault while looking at the header of one fixture file.
type nativeGitReadFailure struct {
	SidecarStoreBackend
	path string
}

// Leaves every path other than the one selected file on the normal backend.
func (self *nativeGitReadFailure) Open(path string) (io.ReadCloser, error) {
	if path == self.path {
		return io.NopCloser(iotest.ErrReader(errors.New("fixture file read failed"))), nil
	}
	return self.SidecarStoreBackend.Open(path)
}
