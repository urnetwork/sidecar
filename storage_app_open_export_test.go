//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The storage component's seam for the external tests, which build an app's store with the engines a host links
// (storageengines) and so cannot sit in this package.

package sidecar

import (
	"context"
	"runtime"
	"testing"
	"time"
)

// One phone: an enrolled network whose store this device holds, which a test opens and closes as an app's process does.
type StorageAppTestPhone struct {
	instance   *SidecarInstance
	enrollment *testEnrollment
}

// A phone on Community that last held its own island, as storage.state kept it, so its store opens with no api.
func NewStorageAppTestPhone(t *testing.T) *StorageAppTestPhone {
	t.Helper()
	instance, enrollment := newTestEnrolledInstance(t)
	sidecar := newTestStorageSidecar(t, instance, enrollment.sidecarId)
	sidecar.networkId = &enrollment.networkId
	if err := sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.LastMode, record.LastHolderId = string(StorageModeIsland), &enrollment.sidecarId
	}); err != nil {
		t.Fatal(err)
	}
	return &StorageAppTestPhone{instance: instance, enrollment: enrollment}
}

func (self *StorageAppTestPhone) NetworkId() Id {
	return self.enrollment.networkId
}

// Starts the app's Sidecar in the background and waits for its store. The test closes it, or its end does.
func (self *StorageAppTestPhone) Open(t *testing.T, engines SidecarStorageEngines, disk StorageFs) (*Sidecar, *StorageService) {
	t.Helper()
	settings := testSidecarSettings(newTestSidecarPlatform())
	settings.Connect.StorageEngines, settings.Connect.StorageFs = engines, disk
	host := &foregroundTestHost{
		testSidecarHost: &testSidecarHost{store: self.instance.Store(&self.enrollment.networkId)},
		policy:          SidecarForegroundSettings{ForegroundOnly: true, InitiallyPaused: true},
	}
	running, err := NewSidecar(context.Background(), host, nil, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { self.Close(t, running) })
	// the store opens from what it kept, which may be before the core has read who this device is
	ctx, cancel := context.WithTimeout(t.Context(), sidecarTestTimeout)
	defer cancel()
	if _, err := running.AwaitIdentity(ctx); err != nil {
		t.Fatalf("the phone's identity: %v", err)
	}
	for end := time.Now().Add(sidecarTestTimeout); ; runtime.Gosched() {
		if storage := running.storageComponent(); storage != nil {
			if service := storage.Service(); service != nil {
				return running, service
			}
		}
		if end.Before(time.Now()) {
			t.Fatal("the phone's store did not open")
		}
	}
}

// Ends the app's Sidecar, its store closed when it returns.
func (self *StorageAppTestPhone) Close(t *testing.T, running *Sidecar) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), sidecarTestTimeout)
	defer cancel()
	if err := running.CloseAndWait(ctx); err != nil {
		t.Errorf("closing the app's Sidecar: %v", err)
	}
}
