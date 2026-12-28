//go:build !sidecar_http && !sidecar_page && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

package sidecar

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A backend that fails the test on any write.
type testReadOnlyBackend struct {
	*osStoreBackend
	t *testing.T
}

func (self *testReadOnlyBackend) CreateTemp() (SidecarStoreBackendFile, error) {
	self.t.Error("a file was written")
	return nil, ErrSidecarStoreFailed
}

func (self *testReadOnlyBackend) OpenAppend(path string) (SidecarStoreBackendAppendFile, bool, error) {
	self.t.Errorf("%s was appended to", path)
	return nil, false, ErrSidecarStoreFailed
}

func (self *testReadOnlyBackend) Remove(path string) error {
	self.t.Errorf("%s was removed", path)
	return ErrSidecarStoreFailed
}

// The storage in a state that nobody has open: its size, when it was used last and whether its keys are here, also while
// the key store is locked, and with nothing written. What an erase is taking isn't told, and a state that isn't there has none.
func TestTheStorageOfAClosedStateIsToldWithoutItsKeys(t *testing.T) {
	directory := t.TempDir()
	osBackend, err := newSidecarOsBackend(directory, syncOsDirectory)
	if err != nil {
		t.Fatal(err)
	}
	instance := newInstanceOn(t, osBackend, newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	leftId, goingId, usedAt := NewId(), NewId(), time.UnixMilli(1_700_000_000_000)
	for name, byteCount := range map[string]int{
		storePlaceName(testNetworkId, Id{}): 3, storePlaceName(testNetworkId, NewId()): 4, storePlaceName(leftId, Id{}): 5, storePlaceName(goingId, Id{}): 6,
	} {
		path := filepath.Join(directory, storeTreeName, name, "seg", "object")
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, make([]byte, byteCount), 0o600), os.Chtimes(path, usedAt, usedAt)); err != nil {
			t.Fatal(err)
		}
	}
	edit := func(change func(document *sidecarStateDocument)) {
		instance.operationLock.Lock()
		defer instance.operationLock.Unlock()
		if err := instance.editDocumentWithLock(func(document *sidecarStateDocument) error {
			change(document)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	edit(func(document *sidecarStateDocument) {
		document.LeftStores = []sidecarLeftStores{{NetworkId: leftId, Kept: true, LeftAtMillis: 1}, {NetworkId: goingId, LeftAtMillis: 1}}
	})
	args := &SidecarInstanceArgs{Backend: &testReadOnlyBackend{osStoreBackend: osBackend, t: t}, Settings: cheapKeychainSettings()}
	storages, err := SidecarStateStorages(args)
	if err != nil || len(storages) != 2 {
		t.Fatalf("%+v, %v", storages, err)
	}
	if own := storages[0]; own.ByteCount != 7 || !own.KeysKept || !own.ChangedAt.Equal(usedAt) {
		t.Errorf("with its keys: %+v", own)
	}
	if left := storages[1]; left.ByteCount != 5 || left.KeysKept || !left.ChangedAt.Equal(usedAt) {
		t.Errorf("without them: %+v", left)
	}
	edit(func(document *sidecarStateDocument) {
		document.NetworkRecords, document.ErasingNetworks = nil, []sidecarErasingNetwork{{NetworkId: testNetworkId}}
	})
	if storages, err := SidecarStateStorages(args); err != nil || len(storages) != 1 || storages[0].ByteCount != 5 {
		t.Errorf("while an erase takes the first: %+v, %v", storages, err)
	}

	emptyBackend, err := newSidecarOsBackend(t.TempDir(), syncOsDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if storages, err := SidecarStateStorages(&SidecarInstanceArgs{Backend: emptyBackend, Settings: cheapKeychainSettings()}); err != nil || len(storages) != 0 {
		t.Errorf("no state: %+v, %v", storages, err)
	}
}
