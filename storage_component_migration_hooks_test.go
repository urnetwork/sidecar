//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !sidecar_page && !js

// Startup may race a request for the same migration engine.
package sidecar

import (
	"testing"
	"time"
)

// Pause the first caller immediately after publication. The component must be able to restore the
// bar and announce it before the first caller resumes, with exactly one source and one event.
func TestStorageComponentRestoresMigrationDuringPublication(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	writeTestStorageUpgrade(t, instance, thisId)
	sidecar := newTestStorageSidecar(t, instance, thisId)
	component := newTestStorageComponent(t, sidecar, false)
	events := recordStorageEvents(sidecar)
	published := make(chan struct{})
	resume := make(chan struct{})
	finished := make(chan *StorageMigrationEngine, 1)
	SetTestHooks(&TestHooks{Barrier: func(name, key string) {
		if name == "storage_migrate.publish.after" {
			close(published)
			<-resume
		}
	}})
	defer SetTestHooks(nil)
	go func() {
		finished <- sidecar.StorageMigrations()
	}()
	select {
	case <-published:
	case <-finished:
		t.Fatal("the first caller returned before reaching the publication barrier")
	case <-time.After(sidecarTestTimeout):
		close(resume)
		t.Fatal("the first caller did not publish the engine")
	}
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
	before := events.list()
	close(resume)
	first := <-finished
	if first == nil || first != sidecar.StorageMigrations() {
		t.Fatal("the two callers did not share the engine")
	}
	if len(before) != 1 {
		t.Fatalf("want one event before the initializer resumed, got %d", len(before))
	}
	state := before[0]
	if state.Migrations != 1 || state.MigrationBytes != 512 || state.Migration != string(SidecarMigrationPending) {
		t.Fatalf("the first event missed the restored upgrade: %+v", state)
	}
	if len(events.list()) != 1 {
		t.Fatal("the resumed initializer announced the upgrade a second time")
	}
	sidecar.storage.stateLock.Lock()
	count := 0
	for _, entry := range sidecar.storage.sources {
		if entry.name == "migrate" {
			count += 1
		}
	}
	sidecar.storage.stateLock.Unlock()
	if count != 1 {
		t.Fatalf("want one migration status source, got %d", count)
	}
}
