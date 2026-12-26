//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

// The component's part of a restore by a device with no other left (storage_recover_alone_act.go): the restore has the
// store's disk to itself, whatever asks the component to open the store meanwhile, and the store opens again after it.
// Synthetic values only.

import (
	"errors"
	"net/http"
	"testing"
	"time"
)

// A clock whose waits are over at once.
type hastyTestClock struct {
	*identityTestClock
}

func (self *hastyTestClock) After(timeout time.Duration) <-chan time.Time {
	self.advance(timeout)
	over := make(chan time.Time, 1)
	over <- self.Now()
	return over
}

// The 12 words are entered once, though the store doesn't answer the first reads after the admission. They are erased at
// the end, and other refusals are answered at once.
func TestTheWordsOfARestoredStoreAreEnteredOnceWhileItReadsItsLog(t *testing.T) {
	world := newRecoverTestWorld(t, false)
	world.sidecar.clock = &hastyTestClock{identityTestClock: world.clock}
	world.heads.unanswered = 3
	code := recoverTestCode(t, world.words)
	recovery, err := world.sidecar.recoverWithCodeOnceRead(t.Context(), code, SidecarActConfirmed, DefaultStorageRecoverAloneSettings())
	if err != nil || recovery.Phase != SidecarRecoveryAnchored {
		t.Fatalf("the words, entered once: %+v %v", recovery, err)
	}
	if !code.erased || len(world.heads.reads) != 4 || len(world.api.postsSoFar(t)) != 1 {
		t.Fatalf("erased %t, head reads %v, admissions posted %d", code.erased, world.heads.reads, len(world.api.postsSoFar(t)))
	}

	// nor does the store's key service answer at once
	world = newRecoverTestWorld(t, false)
	world.sidecar.clock = &hastyTestClock{identityTestClock: world.clock}
	world.groups.unanswered = 3
	code = recoverTestCode(t, world.words)
	recovery, err = world.sidecar.recoverWithCodeOnceRead(t.Context(), code, SidecarActConfirmed, DefaultStorageRecoverAloneSettings())
	if err != nil || recovery.Phase != SidecarRecoveryAnchored || !code.erased || world.groups.unanswered != 0 || len(world.api.postsSoFar(t)) != 1 {
		t.Fatalf("the words, entered once while the key service doesn't answer: %+v %v", recovery, err)
	}
	if storageAloneUnread(&GkmError{Status: http.StatusForbidden}) || storageAloneUnread(ErrSidecarRecoveryStopped) || storageAloneUnread(nil) {
		t.Fatal("a refusal, or no error, is asked for again")
	}

	world = newRecoverTestWorld(t, false)
	world.heads.unanswered = 1
	code = recoverTestCode(t, world.words)
	// this clock's waits never end, so only the timeout does
	settings := &StorageRecoverAloneSettings{ReadTimeout: time.Millisecond, ReadInterval: time.Millisecond}
	if _, err := world.sidecar.recoverWithCodeOnceRead(t.Context(), code, SidecarActConfirmed, settings); !errors.Is(err, ErrConfigHeadUnavailable) || !code.erased {
		t.Fatalf("a store that never answers: %v, erased %t", err, code.erased)
	}

	code = recoverTestCode(t, recoverTestWords(t, 0x41))
	if _, err := world.sidecar.recoverWithCodeOnceRead(t.Context(), code, SidecarActConfirmed, DefaultStorageRecoverAloneSettings()); !errors.Is(err, ErrSidecarRecoveryOtherCode) || !code.erased {
		t.Fatalf("other words: %v, erased %t", err, code.erased)
	}
}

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
