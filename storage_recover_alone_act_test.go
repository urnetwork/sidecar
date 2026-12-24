//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

// The component's part of a restore by a device with no other left (storage_recover_alone_act.go): the restore has the
// store's disk to itself, whatever asks the component to open the store meanwhile, and the store opens again after it.
// Synthetic values only.

import (
	"errors"
	"testing"
)

func TestStorageComponentGivesARestoreItsDiskAlone(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	if err := sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.LastMode, record.LastHolderId = string(StorageModeIsland), &thisId
	}); err != nil {
		t.Fatal(err)
	}
	component := newTestStorageComponent(t, sidecar, true)
	if err := component.restoreAlone(t.Context(), testNetworkId, func(*StorageBackend) error { return nil }); !errors.Is(err, ErrStorageStoreUnreachable) {
		t.Fatalf("a restore before the store's first opening: %v", err)
	}
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
	before := component.Service()
	if before == nil {
		t.Fatal("the island did not open")
	}
	if err := component.restoreAlone(t.Context(), NewId(), func(*StorageBackend) error { return nil }); !errors.Is(err, ErrStorageStoreUnreachable) {
		t.Fatalf("another network's restore: %v", err)
	}

	const name = "migrate/restored-by-a-test"
	failure := errors.New("planted")
	for _, planted := range []error{nil, failure} {
		err := component.restoreAlone(t.Context(), testNetworkId, func(backend *StorageBackend) error {
			if component.Service() != nil {
				t.Error("the store is open during its restore")
			}
			component.reconcile()
			if component.Service() != nil {
				t.Error("the store opened during its restore")
			}
			if err := component.restoreAlone(t.Context(), testNetworkId, func(*StorageBackend) error { return nil }); !errors.Is(err, ErrStorageStoreUnreachable) {
				t.Errorf("a second restore beside it: %v", err)
			}
			return errors.Join(backend.WriteControl(t.Context(), name, []byte("kept")), planted)
		})
		if !errors.Is(err, planted) {
			t.Fatalf("the restore: %v, want %v", err, planted)
		}
		service := component.Service()
		if service == nil || service == before {
			t.Fatal("the store did not open again")
		}
		if body, err := service.Backend().ReadControl(t.Context(), name); err != nil || string(body) != "kept" {
			t.Fatalf("the store opened elsewhere than the restore wrote: %q, %v", body, err)
		}
	}

	component.Locked()
	if err := component.restoreAlone(t.Context(), testNetworkId, func(*StorageBackend) error { return nil }); !errors.Is(err, ErrStorageStoreUnreachable) {
		t.Fatalf("a restore while locked: %v", err)
	}
	if component.Service() != nil {
		t.Fatal("a refused restore opened the locked store")
	}
}
