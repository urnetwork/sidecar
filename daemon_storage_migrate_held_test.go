//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

package sidecar

// The daemon's storage.* methods on a device whose store another holds (daemon_storage_migrate.go's held paragraph;
// storage_migrate_remote.go; §11.13.1's driver and bar rows; STORAGE-814 T48): storage.migrations lists the holder's
// migrations beside this device's own, each naming the holder; storage.migrate, storage.pause and storage.resume of
// one this device's records do not hold go to the holder's route, a whole move refused at once; a migration neither
// holds is refused as before, and a holder that does not answer is named in the list while this device's own still
// show. Synthetic values only.

import (
	"bytes"
	"errors"
	"net/http"
	"testing"
	"time"
)

func TestDaemonStorageMigrateDrivesTheHoldersMigrations(t *testing.T) {
	ctx := t.Context()
	thisId, holderId, destinationId := NewId(), NewId(), NewId()
	// the holder: its engine behind its route, which admits this device as a driver
	holderEngine := newStorageMigrateDriverTestEngine(t)
	route := newStorageMigrateDriverTestRoute(holderEngine, thisId, nil)
	defer route.close()
	transport := &storageMigrateDriverTestTransport{
		route: route,
		peer:  &StoragePeer{SidecarId: thisId, IdentityPublicKey: []byte{1}, Class: StoragePeerAdmitted},
	}
	driver, err := NewStorageMigrateDriver(StorageEndpoint{Url: StorageServiceUrl, Transport: transport}, nil)
	if err != nil {
		t.Fatal(err)
	}
	merge, err := holderEngine.Propose(ctx, &StorageMigrationProposal{
		MigrationId:  NewId(),
		Reason:       SidecarMigrationDesignated,
		Source:       StorageStoreRef{Mode: StorageModeIsland, HolderId: &holderId},
		Destinations: []StorageStoreRef{{Mode: StorageModeNetwork, HolderId: &destinationId}},
		Repos:        []*SidecarMigrationRepo{{RepoId: NewId(), Admin: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	whole, err := holderEngine.ProposeWhole(ctx, &StorageMigrationProposal{
		MigrationId:  NewId(),
		Reason:       SidecarMigrationStoreMoved,
		Source:       StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holderId, GenesisSha256: bytes.Repeat([]byte{8}, 32)},
		Destinations: []StorageStoreRef{{Mode: StorageModeNetwork, HolderId: &destinationId}},
		Repos:        []*SidecarMigrationRepo{{RepoId: NewId(), Admin: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	// this device: its own records, holding one migration of its own
	instance, _, _ := enrolledInstance(t)
	sidecar := newTestStorageSidecar(t, instance, thisId)
	ownEngine := newStorageMigrateDriverTestEngine(t)
	own, err := ownEngine.Propose(ctx, &StorageMigrationProposal{
		MigrationId:  NewId(),
		Reason:       SidecarMigrationUpgrade,
		Source:       StorageStoreRef{Mode: StorageModeIsland, HolderId: &thisId},
		Destinations: []StorageStoreRef{{Mode: StorageModeHosted}},
		Repos:        []*SidecarMigrationRepo{{RepoId: NewId(), Admin: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	installDaemonStorageMigrateEngine(t, sidecar, ownEngine)
	daemon := newDispatchTestDaemon(t)
	jobs := daemonStorageJobsOf(daemon)
	jobs.holderDriver = func(running *Sidecar) (*StorageMigrateDriver, Id, error) {
		return driver, holderId, nil
	}
	methods := daemonStorageMigrateMethodsByName(daemon)

	result, err := callDaemonStorageMigrate(t, methods[DaemonMethodStorageMigrations], sidecar, &DaemonStorageMigrationsParams{}, false)
	if err != nil {
		t.Fatal(err)
	}
	listed := result.(*DaemonStorageMigrationsReply)
	if len(listed.Migrations) != 3 || listed.HolderError != "" {
		t.Fatalf("the list: %+v", listed)
	}
	byId := map[Id]*DaemonStorageMigration{}
	for _, migration := range listed.Migrations {
		byId[migration.MigrationId] = migration
	}
	if migration := byId[own.MigrationId]; migration == nil || migration.Holder != nil || migration.Driver == nil || *migration.Driver != thisId {
		t.Fatalf("this device's own migration: %+v", migration)
	}
	for _, migrationId := range []Id{merge.MigrationId, whole.MigrationId} {
		if migration := byId[migrationId]; migration == nil || migration.Holder == nil || *migration.Holder != holderId ||
			migration.Driver == nil || *migration.Driver != thisId {
			t.Fatalf("the holder's migration: %+v", migration)
		}
	}

	reply := callDaemonStorageMigrateReply(t, methods[DaemonMethodStorageMigrate], sidecar, &DaemonStorageMigrateParams{Migration: whole.MigrationId.String()})
	if reply.Refusal == nil || reply.Refusal.Code != StorageRefusalRefused || reply.Migration != nil {
		t.Fatalf("a held whole move's start: %+v", reply)
	}
	reply = callDaemonStorageMigrateReply(t, methods[DaemonMethodStorageMigrate], sidecar, &DaemonStorageMigrateParams{Migration: merge.MigrationId.String()})
	if reply.Refusal != nil || reply.Migration == nil || reply.Migration.Holder == nil || *reply.Migration.Holder != holderId {
		t.Fatalf("a held migration's start: %+v", reply)
	}
	route.jobs.Wait()
	held, err := holderEngine.Get(merge.MigrationId)
	if err != nil || held.State != SidecarMigrationRunning || held.Destination == nil || storageMigrateHolder(*held.Destination) != destinationId {
		t.Fatalf("the holder's run: %+v, %v", held, err)
	}
	reply = callDaemonStorageMigrateReply(t, methods[DaemonMethodStoragePause], sidecar, &DaemonStorageMigrationParams{Migration: merge.MigrationId.String()})
	if reply.Refusal != nil || reply.Migration == nil || reply.Migration.State != string(SidecarMigrationPaused) || reply.Migration.Holder == nil {
		t.Fatalf("a held migration's pause: %+v", reply)
	}
	reply = callDaemonStorageMigrateReply(t, methods[DaemonMethodStorageResume], sidecar, &DaemonStorageMigrationParams{Migration: merge.MigrationId.String()})
	if reply.Refusal != nil || reply.Migration == nil || reply.Migration.Holder == nil {
		t.Fatalf("a held migration's resume: %+v", reply)
	}
	route.jobs.Wait()
	if held, err := holderEngine.Get(merge.MigrationId); err != nil || held.State != SidecarMigrationRunning {
		t.Fatalf("the holder's resumed run: %+v, %v", held, err)
	}
	reply = callDaemonStorageMigrateReply(t, methods[DaemonMethodStorageMigrate], sidecar, &DaemonStorageMigrateParams{
		Migration: merge.MigrationId.String(), Clash: NewId().String(), Choice: string(SidecarMigrationSkip),
	})
	if reply.Refusal == nil || reply.Refusal.Code != StorageRefusalRefused {
		t.Fatalf("a clash neither holds: %+v", reply)
	}
	reply = callDaemonStorageMigrateReply(t, methods[DaemonMethodStorageMigrate], sidecar, &DaemonStorageMigrateParams{Migration: NewId().String()})
	if reply.Refusal == nil || reply.Refusal.Code != StorageRefusalRefused {
		t.Fatalf("a migration neither holds: %+v", reply)
	}

	// the holder does not answer: this device's own still show, and the list says why the holder's do not
	offline, err := NewStorageMigrateDriver(StorageEndpoint{Url: StorageServiceUrl, Transport: evsTestRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, ErrStorageStoreUnreachable
	})}, nil)
	if err != nil {
		t.Fatal(err)
	}
	jobs.holderDriver = func(running *Sidecar) (*StorageMigrateDriver, Id, error) {
		return offline, holderId, nil
	}
	result, err = callDaemonStorageMigrate(t, methods[DaemonMethodStorageMigrations], sidecar, &DaemonStorageMigrationsParams{}, false)
	if err != nil {
		t.Fatal(err)
	}
	listed = result.(*DaemonStorageMigrationsReply)
	if len(listed.Migrations) != 1 || listed.Migrations[0].MigrationId != own.MigrationId || listed.HolderError == "" {
		t.Fatalf("the list with the holder away: %+v", listed)
	}
	if _, err := callDaemonStorageMigrate(t, methods[DaemonMethodStoragePause], sidecar, &DaemonStorageMigrationParams{Migration: merge.MigrationId.String()}, true); !errors.Is(err, ErrStorageStoreUnreachable) {
		t.Fatalf("a held act with the holder away: %v", err)
	}
}

// A holder that never answers, as one that has just gone away and whose stream still stands.
type silentStorageHolder struct{}

// Never answers: a holder that is silent until the request ends.
func (silentStorageHolder) RoundTrip(request *http.Request) (*http.Response, error) {
	<-request.Context().Done()
	return nil, request.Context().Err()
}

// The moves this device holds itself are listed though the store's holder does not answer, well before the call that asks
// for them ends, and the list says that the holder's are missing.
func TestDaemonStorageMigrationsOutliveASilentHolder(t *testing.T) {
	thisId, holderId := NewId(), NewId()
	driver, err := NewStorageMigrateDriver(StorageEndpoint{Url: StorageServiceUrl, Transport: silentStorageHolder{}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	instance, _, _ := enrolledInstance(t)
	sidecar := newTestStorageSidecar(t, instance, thisId)
	settings := *sidecar.settings
	settings.Storage = DefaultSidecarStorageSettings()
	settings.Storage.Device.HolderListTimeout = time.Millisecond
	sidecar.settings = &settings
	engine := newStorageMigrateDriverTestEngine(t)
	own, err := engine.Propose(t.Context(), &StorageMigrationProposal{
		MigrationId:  NewId(),
		Reason:       SidecarMigrationUpgrade,
		Source:       StorageStoreRef{Mode: StorageModeIsland, HolderId: &thisId},
		Destinations: []StorageStoreRef{{Mode: StorageModeHosted}},
		Repos:        []*SidecarMigrationRepo{{RepoId: NewId(), Admin: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	installDaemonStorageMigrateEngine(t, sidecar, engine)
	jobs := NewStorageMigrationJobs(t.Context(), nil)
	jobs.holderDriver = func(*Sidecar) (*StorageMigrateDriver, Id, error) { return driver, holderId, nil }
	list, err := jobs.List(t.Context(), sidecar)
	if err != nil || len(list.Migrations) != 1 || list.Migrations[0].Migration.MigrationId != own.MigrationId || list.HolderError == "" {
		t.Errorf("the list with a silent holder: %+v, %v", list, err)
	}
}
