//go:build !sidecar_http && !ios_extension && !js

package sidecar

// What still holds a Sidecar once it closed.

import (
	"context"
	"runtime"
	"sync/atomic"
	"testing"
	"weak"
)

// A closed Sidecar is let go with everything made beside it, since an app that switches networks or signs out goes on
// with the next one in the same process: its evs client, whose hooks lead back to it, that client's queue and cache, and
// its own parts: the store tracker, the storage join and the migration engine.
func TestClosedSidecarIsLetGo(t *testing.T) {
	var closed weak.Pointer[Sidecar]
	// a test of its own, so its cleanups, which hold the instance, are gone as it ends
	if !t.Run("closed", func(t *testing.T) {
		instance, enrollment := newTestEnrolledInstance(t)
		// a host's log may hold the Sidecar, and each part's store leads to it
		log := &testSidecarHoldingLog{Logger: instance.log}
		instance.log = log
		sidecar, err := NewSidecar(context.Background(), &testSidecarHost{store: instance.Store(&enrollment.networkId)}, nil, testSidecarSettings(newTestSidecarPlatform()))
		if err != nil {
			t.Fatal(err)
		}
		log.sidecar.Store(sidecar)
		awaitSidecarStatus(t, sidecar, atStatus(SidecarStateOffline, 1))
		args, err := sidecar.EvsClientArgs(newGkmRefusingClient(), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		client, err := NewEvsClient(args)
		if err != nil {
			t.Fatal(err)
		}
		client.writeQueue()
		client.mirrorCache()
		sidecar.AddStoreListener(func(*StorageStoreHandle) { sidecar.StorageChanged() })
		sidecar.storageJoin()
		if sidecar.StorageMigrations() == nil {
			t.Fatal("no migration engine")
		}
		client.Close()
		ctx, cancel := context.WithTimeout(context.Background(), sidecarTestTimeout)
		defer cancel()
		if err := sidecar.CloseAndWait(ctx); err != nil {
			t.Fatal(err)
		}
		// a listener that the join still has leads to it too
		sidecar.storageJoin().networkListener = &StorageListener{service: &testSidecarHoldingService{sidecar: sidecar}}
		closed = weak.Make(sidecar)
	}) {
		return
	}
	runtime.GC()
	runtime.GC()
	if closed.Value() != nil {
		t.Error("a closed Sidecar stays for the rest of the process")
	}
}

// A host's log that holds the Sidecar it logs for.
type testSidecarHoldingLog struct {
	Logger
	sidecar atomic.Pointer[Sidecar]
}

// A store's service that holds the Sidecar it serves for.
type testSidecarHoldingService struct {
	StorageListenService
	sidecar *Sidecar
}
