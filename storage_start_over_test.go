//go:build !sidecar_http && !sidecar_page && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

package sidecar

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// What a device makes by itself is nothing stored, any other repo is, and a log that another device started tells nothing.
func TestWhatWasStoredSinceAStartOver(t *testing.T) {
	net := newTestConfigNet(t)
	if stored, err := storedSinceStart(nil, net.owner.sidecarId); err != nil || stored {
		t.Fatalf("a store that never began: %t, %v", stored, err)
	}
	if stored, err := storedSinceStart(net.log.State(), net.owner.sidecarId); err != nil || stored {
		t.Fatalf("the network's config alone: %t, %v", stored, err)
	}
	_, err := storedSinceStart(net.log.State(), testConfigId("another device"))
	requireError(t, err, ErrSidecarStorageSinceUnknown)
	net.createGeneralRepo("files")
	if stored, err := storedSinceStart(net.log.State(), net.owner.sidecarId); err != nil || !stored {
		t.Fatalf("a folder: %t, %v", stored, err)
	}
	_, err = storedSinceStart(net.log.State(), testConfigId("another device"))
	requireError(t, err, ErrSidecarStorageSinceUnknown)
}

// Asked at each of the act's moments: with no store, while the store is open, under the instance's operation lock, and once
// the store has closed. A store that doesn't read, or that something else has open, is an error each time.
func TestWhatWasStoredIsAskedAtEveryMomentOfATakeBack(t *testing.T) {
	world := newTestStorePlaceWorld(t)
	type answer struct {
		stored bool
		err    error
	}
	ask := func(moment string) error {
		t.Helper()
		answers := make(chan answer, 1)
		go func() {
			stored, err := world.component.startOverStored(t.Context(), world.record)
			answers <- answer{stored: stored, err: err}
		}()
		select {
		case answer := <-answers:
			if answer.stored {
				t.Errorf("%s: something was stored", moment)
			}
			return answer.err
		case <-time.After(30 * time.Second):
			t.Fatalf("%s: no answer", moment)
			return nil
		}
	}
	nothing := func(moment string) {
		t.Helper()
		if err := ask(moment); err != nil {
			t.Errorf("%s: %v", moment, err)
		}
	}
	nothing("before a store")
	if world.open() == nil {
		t.Fatal(world.component.openErr)
	}
	nothing("with the store open")
	func() {
		world.instance.operationLock.Lock()
		defer world.instance.operationLock.Unlock()
		nothing("inside a write, with the store open")
	}()
	world.component.Locked()
	nothing("with the store closed")
	func() {
		world.instance.operationLock.Lock()
		defer world.instance.operationLock.Unlock()
		nothing("inside a write, with the store closed")
	}()

	name := storePlaceName(world.record.NetworkId, Id{})
	held, err := OpenStorageBackend(world.component.fs, name, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	requireError(t, ask("while something else has it open"), ErrStorageHeld)
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(world.directory, name)); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(world.directory, name, "seg"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(world.directory, name, "seg", "object"), []byte("no store"), 0o600); err != nil {
		t.Fatal(err)
	}
	requireError(t, ask("with a store that doesn't read"), ErrStorageFormat)
}
