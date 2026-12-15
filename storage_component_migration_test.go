//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

import "testing"

// Reopening the island puts the service's status source after the migration engine's. The same pending
// migration must show in either order, even before the service sees an inbound move.
func TestStorageComponentKeepsPendingMigrationOnReopen(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	if err := sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.LastMode, record.LastHolderId = string(StorageModeIsland), &thisId
	}); err != nil {
		t.Fatal(err)
	}
	component := newTestStorageComponent(t, sidecar, false)
	env := &SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log}
	component.Opened(env)
	first := component.Service()
	if first == nil {
		t.Fatal("the island did not open")
	}
	engine := sidecar.StorageMigrations()
	if engine == nil {
		t.Fatal("the migration engine did not open")
	}
	const repoByteCount = 512
	migrationId := NewId()
	if _, err := engine.Propose(t.Context(), &StorageMigrationProposal{
		MigrationId:  migrationId,
		Reason:       SidecarMigrationDowngrade,
		Source:       StorageStoreRef{Mode: StorageModeHosted},
		Destinations: []StorageStoreRef{{Mode: StorageModeIsland, HolderId: &thisId}},
		Repos:        []*SidecarMigrationRepo{{RepoId: NewId(), Admin: true, ByteCount: repoByteCount}},
	}); err != nil {
		t.Fatal(err)
	}
	check := func(state *SidecarStorageState, count int) {
		t.Helper()
		if !state.HolderReachable || state.Migrations != count ||
			state.MigrationBytes != repoByteCount || state.Migration != string(SidecarMigrationPending) {
			t.Fatalf("want %d migrations and a pending repo of %d bytes on the island, got %+v", count, repoByteCount, state)
		}
	}
	check(sidecar.StorageStatus(), 1)

	component.Locked()
	events := recordStorageEvents(sidecar)
	component.Opened(env)
	reopened := component.Service()
	if reopened == nil || reopened == first {
		t.Fatal("the island did not reopen")
	}
	check(sidecar.StorageStatus(), 1)
	seen := false
	for _, state := range events.list() {
		if state.HolderReachable {
			check(state, 1)
			seen = true
		}
	}
	if !seen {
		t.Fatal("no storage event announced the reopened island")
	}

	// Count the same migration once and keep a larger count from the service.
	end := reopened.BeginInbound(migrationId)
	defer end()
	check(sidecar.StorageStatus(), 1)
	endOther := reopened.BeginInbound(NewId())
	defer endOther()
	check(sidecar.StorageStatus(), 2)
}
