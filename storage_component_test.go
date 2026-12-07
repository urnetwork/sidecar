//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

// The storage component (storage_component.go): it opens the island this device holds at Unlock, with no client
// generation and no api, from the last mode storage.state kept; it closes the store at a lock, so the store opens again
// (its lock released, its files synced); the network store is held only by a daemon host, which then holds the
// instance off auto-lock, and an app host refuses it; Pro and Team open nothing. On this system's disk under the
// test's temporary directory. Synthetic values only.

import (
	"errors"
	"testing"
)

// A storage component over sidecar on a fresh disk, as a daemon host or an app host.
func newTestStorageComponent(t *testing.T, sidecar *Sidecar, appHost bool) *storageComponent {
	t.Helper()
	disk, err := NewStorageOsFs(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	component := &storageComponent{
		sidecar: sidecar,
		engines: func(host *ServiceHost) (HttpEngine, HttpEngine, error) {
			return hostHttpEngine{}, hostHttpEngine{}, nil
		},
		fs:      disk,
		appHost: appHost,
	}
	t.Cleanup(component.Close)
	return component
}

// Opened at Unlock, before any generation, the island opens from the last mode kept; Locked closes it, and it opens
// again at the next Open.
func TestStorageComponentOpensTheIslandAtUnlock(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	if err := sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.LastMode, record.LastHolderId = string(StorageModeIsland), &thisId
		record.CapSet, record.CapByteCount = true, 1<<20
	}); err != nil {
		t.Fatal(err)
	}
	component := newTestStorageComponent(t, sidecar, false)
	if sidecar.runningGeneration() != nil {
		t.Fatal("a generation runs")
	}
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
	service := component.Service()
	if service == nil {
		t.Fatal("the island did not open at Unlock")
	}
	if sidecar.runningGeneration() != nil {
		t.Fatal("opening the store started a generation")
	}
	state := sidecar.StorageStatus()
	if state.Mode != "island" || !state.HolderThis || state.CapBytes != 1<<20 || !state.HolderReachable || state.DiskBytes <= 0 {
		t.Fatalf("state %+v", state)
	}
	// an island takes no hold: its device locks as before
	if count := instance.holdCount.Load(); count != 0 {
		t.Errorf("an island holds the instance: %d", count)
	}

	component.Locked()
	if component.Service() != nil {
		t.Fatal("the store stayed open past the lock")
	}
	if state := sidecar.StorageStatus(); state.StoreBytes != 0 || state.HolderReachable {
		t.Errorf("the closed service still reports: %+v", state)
	}
	// closed, synced and unlocked: the next Open opens the same directory again
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
	if reopened := component.Service(); reopened == nil || reopened == service || reopened.Directory() != service.Directory() {
		t.Fatal("the store did not open again")
	}
	component.Close()
	if component.Service() != nil {
		t.Fatal("Close left the store open")
	}
}

// The network store: a daemon host holding it holds the instance; an app host refuses it; another holder's network
// and Pro open nothing.
func TestStorageComponentHoldsTheNetworkStoreOnlyOnADaemon(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId, otherId := NewId(), NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &thisId, "desk", true })

	app := newTestStorageComponent(t, sidecar, true)
	if _, _, err := app.holds(); !errors.Is(err, errStorageAppHostNetworkStore) {
		t.Fatalf("an app host's network store: %v", err)
	}
	if err := app.openStore(testNetworkId, true); !errors.Is(err, errStorageAppHostNetworkStore) {
		t.Fatalf("an app host opened the network store: %v", err)
	}
	app.Opened(&SidecarStoreEnv{NetworkId: testNetworkId})
	if app.Service() != nil {
		t.Fatal("an app host holds the network store")
	}

	daemon := newTestStorageComponent(t, sidecar, false)
	daemon.Opened(&SidecarStoreEnv{NetworkId: testNetworkId})
	if daemon.Service() == nil {
		t.Fatal("the store indexer's daemon did not open the network store")
	}
	if count := instance.holdCount.Load(); count != 1 {
		t.Fatalf("the network store's holder holds the instance %d times", count)
	}
	daemon.Locked()
	if count := instance.holdCount.Load(); count != 0 {
		t.Fatalf("the hold outlived the store: %d", count)
	}

	// another device holds the network store: nothing opens here
	sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &otherId, "indexer", true })
	daemon.Opened(&SidecarStoreEnv{NetworkId: testNetworkId})
	if daemon.Service() != nil {
		t.Fatal("a device that does not hold the network store opened it")
	}
	// Pro: hosted, nothing opens
	sidecar.setStorageLimits(&QuotaLimits{Tier: "pro"})
	daemon.Opened(&SidecarStoreEnv{NetworkId: testNetworkId})
	if daemon.Service() != nil {
		t.Fatal("a Pro network opened a store")
	}
}

// A storage.state that reads Failed opens nothing.
func TestStorageComponentOpensNothingOnAFailedState(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	sidecar := newTestStorageSidecar(t, instance, NewId())
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	store, _, err := sidecar.storageStateStore()
	if err != nil {
		t.Fatal(err)
	}
	writer, err := store.Create(storageStateFileName)
	if err != nil {
		t.Fatal(err)
	}
	writer.Write([]byte("{"))
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	sidecar.forgetStorageStateRecord()
	component := newTestStorageComponent(t, sidecar, false)
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId})
	if component.Service() != nil {
		t.Fatal("a store opened over a Failed storage.state")
	}
}
