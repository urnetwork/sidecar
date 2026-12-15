//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

import (
	"math"
	"testing"
)

// The service reports its own count after the migration engine. A pending migration must still show
// across a reopen, even before the service sees an inbound move.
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
	initial := recordStorageEvents(sidecar)
	component.Opened(env)
	if events := initial.list(); len(events) == 0 || !events[0].HolderReachable {
		t.Fatal("an empty migration journal must not announce the island before its service is ready")
	}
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

// Leave a pending upgrade in the sealed directory, as a previous Sidecar process would.
func writeTestStorageUpgrade(t *testing.T, instance *SidecarInstance, thisId Id) Id {
	t.Helper()
	first := newTestStorageSidecar(t, instance, thisId)
	migrationId := NewId()
	if _, err := first.StorageMigrations().Propose(t.Context(), &StorageMigrationProposal{
		MigrationId:  migrationId,
		Reason:       SidecarMigrationUpgrade,
		Source:       StorageStoreRef{Mode: StorageModeIsland, HolderId: &thisId},
		Destinations: []StorageStoreRef{{Mode: StorageModeHosted}},
		Repos:        []*SidecarMigrationRepo{{RepoId: NewId(), Admin: true, ByteCount: 512}},
	}); err != nil {
		t.Fatal(err)
	}
	return migrationId
}

// An upgrade can leave an island's data on a device whose current store is hosted. The very first
// event after a restart must report the outstanding move without a wizard request or a generation.
func TestStorageComponentRestoresMigrationBeforeHostedStatus(t *testing.T) {
	instance, backend, keyStore := enrolledInstance(t)
	thisId := NewId()
	migrationId := writeTestStorageUpgrade(t, instance, thisId)
	instance.Lock()
	restarted := newInstanceOn(t, backend, keyStore)
	if err := restarted.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	sidecar := newTestStorageSidecar(t, restarted, thisId)
	component := newTestStorageComponent(t, sidecar, false)
	events := recordStorageEvents(sidecar)
	env := &SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log}
	component.Opened(env)
	if component.Service() != nil || sidecar.runningGeneration() != nil {
		t.Fatal("a hosted status read opened a service or started a generation")
	}
	check := func(state *SidecarStorageState) {
		t.Helper()
		if state.Mode != string(StorageModeHosted) || state.Migrations != 1 ||
			state.MigrationBytes != 512 || state.Migration != string(SidecarMigrationPending) {
			t.Fatalf("want a pending 512-byte upgrade, got %+v", state)
		}
	}
	check(sidecar.StorageStatus())
	if len(events.list()) == 0 {
		t.Fatal("the restored migration raised no storage event")
	}
	for _, state := range events.list() {
		check(state)
	}
	engine := sidecar.StorageMigrations()
	if migration, err := engine.Get(migrationId); err != nil || migration.State != SidecarMigrationPending {
		t.Fatalf("opening storage changed the upgrade: %+v, %v", migration, err)
	}
	restarted.Lock()
	component.Locked()
	if state := sidecar.StorageStatus(); state.Migrations != 0 || state.MigrationBytes != 0 || state.Migration != "" {
		t.Fatalf("a locked keychain still reported its upgrade: %+v", state)
	}
	if err := restarted.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	events = recordStorageEvents(sidecar)
	component.Opened(env)
	check(sidecar.StorageStatus())
	if len(events.list()) == 0 {
		t.Fatal("unlock did not announce the cached upgrade")
	}
	check(events.list()[0])
}

// Repairing a failed read must not change a subsequent status poll. Opening the component again
// retries the sealed directory and publishes the complete bar.
func TestStorageComponentRetriesMigrationLoadOnOpen(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	writeTestStorageUpgrade(t, instance, thisId)
	sidecar := newTestStorageSidecar(t, instance, thisId)
	store, _, err := sidecar.storageStateStore()
	if err != nil {
		t.Fatal(err)
	}
	name := storageMigrateRecordName(NewId())
	writer, err := store.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if _, err := writer.Write([]byte("{")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	component := newTestStorageComponent(t, sidecar, false)
	env := &SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log}
	component.Opened(env)
	if err := store.Remove(name); err != nil {
		t.Fatal(err)
	}
	if state := sidecar.StorageStatus(); state.Migrations != 0 || state.MigrationBytes != 0 || state.Migration != "" {
		t.Fatalf("status retried a failed read or published a partial count: %+v", state)
	}
	component.Locked()
	component.Opened(env)
	if state := sidecar.StorageStatus(); state.Migrations != 1 || state.MigrationBytes != 512 {
		t.Fatalf("opening storage did not retry the sealed directory: %+v", state)
	}
}

// A second enrollment on the same Sidecar gets a fresh keychain and a fresh migration engine.
func TestStorageComponentDoesNotCarryMigrationsAcrossEnrollment(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	writeTestStorageUpgrade(t, instance, thisId)
	sidecar := newTestStorageSidecar(t, instance, thisId)
	component := newTestStorageComponent(t, sidecar, false)
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
	previous := sidecar.StorageMigrations()
	if sidecar.StorageStatus().Migrations != 1 {
		t.Fatal("missing first enrollment's upgrade")
	}
	component.Locked()
	other := NewId()
	enrollTestNetwork(t, instance, other)
	sidecar.stateLock.Lock()
	sidecar.networkId = &other
	sidecar.stateLock.Unlock()
	if state := sidecar.StorageStatus(); state.Migrations != 0 || state.MigrationBytes != 0 || state.Migration != "" {
		t.Fatalf("the prior network's status survived enrollment: %+v", state)
	}
	component.Opened(&SidecarStoreEnv{NetworkId: other, Log: sidecar.log})
	if engine := sidecar.StorageMigrations(); engine == nil || engine == previous {
		t.Fatal("the new enrollment did not receive its own engine")
	}
	if state := sidecar.StorageStatus(); state.Migrations != 0 || state.MigrationBytes != 0 || state.Migration != "" {
		t.Fatalf("the new network inherited a migration: %+v", state)
	}
}

// A broken entry must not crash the first status read, wrap the pending bytes, or overwrite a
// separate count reported by the service. These are the in-memory shapes after JSON decoding.
func TestStorageComponentOmitsDamagedMigrationBar(t *testing.T) {
	id := NewId()
	for _, migration := range []*SidecarMigration{
		{MigrationId: id, State: SidecarMigrationPending, Repos: []*SidecarMigrationRepo{nil}},
		{MigrationId: id, State: SidecarMigrationRunning, Repos: []*SidecarMigrationRepo{{ByteCount: -1}}},
		{MigrationId: id, State: SidecarMigrationRunning, Repos: []*SidecarMigrationRepo{{ByteCount: math.MaxInt64}, {ByteCount: 1}}},
		{MigrationId: id, State: "unknown"},
		{State: SidecarMigrationPending},
	} {
		engine := &StorageMigrationEngine{loaded: true, byId: map[Id]*SidecarMigration{id: migration}}
		state := &SidecarStorageState{Migrations: 2}
		engine.FillStorageStatus(state)
		if state.Migrations != 2 || state.MigrationBytes != 0 || state.Migration != "" {
			t.Fatalf("damaged migration changed the bar: %+v", state)
		}
	}
}
