//go:build !ios_extension && !sidecar_http

// The migration engine's own rules (storage-migrate-engine), apart from any store: a proposal's checks, the record a
// restarted engine reads, a person's act alone, a pause of a migration with no run, the bar and its status fields, the
// settings' defaults and a whole move failing closed. The moves themselves are sidecartest's (storage_world_test.go).

package sidecar_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

func storageMigrateTestEngine(t *testing.T, store sidecar.SidecarStore) *sidecar.StorageMigrationEngine {
	t.Helper()
	engine, err := sidecar.NewStorageMigrationEngine(&sidecar.StorageMigrationEngineArgs{
		Store: store,
		Client: func(ctx context.Context, ref sidecar.StorageStoreRef) (*sidecar.EvsClient, error) {
			return nil, errors.New("no store in this test")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

func storageMigrateTestProposal(migrationId sidecar.Id, repoIds ...sidecar.Id) *sidecar.StorageMigrationProposal {
	holderId := sidecar.NewId()
	proposal := &sidecar.StorageMigrationProposal{
		MigrationId:  migrationId,
		Reason:       sidecar.SidecarMigrationUpgrade,
		Source:       sidecar.StorageStoreRef{Mode: sidecar.StorageModeIsland, HolderId: &holderId},
		Destinations: []sidecar.StorageStoreRef{{Mode: sidecar.StorageModeHosted}},
		Repos:        []*sidecar.SidecarMigrationRepo{},
	}
	for _, repoId := range repoIds {
		proposal.Repos = append(proposal.Repos, &sidecar.SidecarMigrationRepo{RepoId: repoId, Admin: true})
	}
	return proposal
}

func TestStorageMigrateProposalRecordAndBar(t *testing.T) {
	store := sidecartest.NewFakeStore().Root()
	engine := storageMigrateTestEngine(t, store)
	if _, err := engine.Propose(t.Context(), &sidecar.StorageMigrationProposal{MigrationId: sidecar.NewId(), Reason: "moved"}); err == nil {
		t.Fatal("a proposal with an unknown reason and no destination was taken")
	}
	migrationId := sidecar.NewId()
	repoIds := []sidecar.Id{sidecar.NewId(), sidecar.NewId()}
	proposed, err := engine.Propose(t.Context(), storageMigrateTestProposal(migrationId, repoIds...))
	if err != nil {
		t.Fatal(err)
	}
	if proposed.State != sidecar.SidecarMigrationPending || len(proposed.Repos) != 2 {
		t.Fatalf("proposed %s with %d repos", proposed.State, len(proposed.Repos))
	}
	// a restarted engine reads the record
	restarted := storageMigrateTestEngine(t, store)
	migrations, err := restarted.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) != 1 || migrations[0].MigrationId != migrationId || migrations[0].Reason != sidecar.SidecarMigrationUpgrade {
		t.Fatalf("the restarted engine lists %v", migrations)
	}
	pending := restarted.Pending()
	if len(pending) != 2 || pending[0].State != sidecar.SidecarMigrationPending {
		t.Fatalf("the bar shows %v", pending)
	}
	// a second proposal of the id answers the held one
	again, err := restarted.Propose(t.Context(), storageMigrateTestProposal(migrationId))
	if err != nil || len(again.Repos) != 2 {
		t.Fatalf("the second proposal: %v, %v", again, err)
	}
}

func TestStorageMigrateTakesOnlyAConfirmedAct(t *testing.T) {
	engine := storageMigrateTestEngine(t, sidecartest.NewFakeStore().Root())
	migrationId := sidecar.NewId()
	if _, err := engine.Propose(t.Context(), storageMigrateTestProposal(migrationId, sidecar.NewId())); err != nil {
		t.Fatal(err)
	}
	for _, origin := range []sidecar.SidecarActOrigin{sidecar.SidecarActMcp, sidecar.SidecarActHook, sidecar.SidecarActUnconfirmed, 0} {
		if _, err := engine.Start(t.Context(), migrationId, sidecar.Id{}, origin); !errors.Is(err, sidecar.ErrStorageRefused) {
			t.Fatalf("Start by %d: %v", origin, err)
		}
		if _, err := engine.ApproveReview(t.Context(), migrationId, origin); !errors.Is(err, sidecar.ErrStorageRefused) {
			t.Fatalf("ApproveReview by %d: %v", origin, err)
		}
	}
	// a pending migration neither pauses nor resumes; its start fails on its store and leaves its record running
	if _, err := engine.Pause(migrationId, sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrStorageMigrationState) {
		t.Fatalf("a pending migration paused: %v", err)
	}
	if _, err := engine.Start(t.Context(), migrationId, sidecar.NewId(), sidecar.SidecarActConfirmed); err == nil {
		t.Fatal("a start into a store not among the destinations")
	}
	if _, err := engine.Start(t.Context(), migrationId, sidecar.Id{}, sidecar.SidecarActConfirmed); err == nil {
		t.Fatal("a start with no store's client")
	}
	paused, err := engine.Pause(migrationId, sidecar.SidecarActConfirmed)
	if err != nil || paused.State != sidecar.SidecarMigrationPaused {
		t.Fatalf("the pause of a migration with no run: %v, %v", paused, err)
	}
}

func TestStorageMigrateWholeMoveFailsClosed(t *testing.T) {
	engine := storageMigrateTestEngine(t, sidecartest.NewFakeStore().Root())
	if _, err := engine.ProposeWhole(t.Context(), storageMigrateTestProposal(sidecar.NewId())); err == nil {
		t.Fatal("a whole move whose source names no Genesis")
	}
	proposal := storageMigrateTestProposal(sidecar.NewId(), sidecar.NewId())
	proposal.Source.GenesisSha256 = bytes.Repeat([]byte{5}, 32)
	proposed, err := engine.ProposeWhole(t.Context(), proposal)
	if err != nil || !proposed.Whole || proposed.State != sidecar.SidecarMigrationPending ||
		!bytes.Equal(proposed.Destinations[0].GenesisSha256, proposal.Source.GenesisSha256) {
		t.Fatalf("a whole move's record: %+v, %v", proposed, err)
	}
	if _, err := engine.Start(t.Context(), proposed.MigrationId, sidecar.Id{}, sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrStorageMigrationIncomplete) {
		t.Fatalf("a whole move: %v", err)
	}
}

func TestStorageMigrateSettingsDefaults(t *testing.T) {
	settings := sidecar.DefaultSidecarStorageSettings().Migrate
	if settings.CopyRoundCount != 3 || settings.CopyRangeByteCount != 1024*1024 || settings.EstimateByteRate != 4*1024*1024 {
		t.Fatalf("defaults %+v", settings)
	}
	if 4*1024*1024 <= settings.CopyRangeByteCount {
		t.Fatal("a copy read past the working set")
	}
}

// A record as a run leaves it, written where the engine keeps it.
func storageMigrateTestRecord(t *testing.T, store sidecar.SidecarStore, migration *sidecar.SidecarMigration) {
	t.Helper()
	data, err := json.Marshal(migration)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := store.Create("migrate/" + migration.MigrationId.String() + ".json")
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
}

// FS-141's pending state at the status (§11.13.1's bar row; §5.4's SidecarStorageState): a proposed migration shows
// with no bytes yet; a running one with each repo's bytes until its free; a repo the person skipped keeps its bar
// standing once its migration is done (QD-1572), and a later migration that frees it clears it; a done migration
// shows nothing more, its state still the newest's.
func TestStorageMigrateBarFillsTheStorageStatus(t *testing.T) {
	store := sidecartest.NewFakeStore().Root()
	engine := storageMigrateTestEngine(t, store)
	state := &sidecar.SidecarStorageState{}
	engine.FillStorageStatus(state)
	if state.Migrations != 0 || state.MigrationBytes != 0 || state.Migration != "" {
		t.Fatalf("no migration filled %+v", state)
	}

	proposedId := sidecar.NewId()
	if _, err := engine.Propose(t.Context(), storageMigrateTestProposal(proposedId, sidecar.NewId())); err != nil {
		t.Fatal(err)
	}
	state = &sidecar.SidecarStorageState{}
	engine.FillStorageStatus(state)
	if state.Migrations != 1 || state.MigrationBytes != 0 || state.Migration != string(sidecar.SidecarMigrationPending) {
		t.Fatalf("a proposed migration filled %+v", state)
	}

	// records as runs leave them, read by a restarted engine
	kept, skipped, moving := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	holderId := sidecar.NewId()
	source := sidecar.StorageStoreRef{Mode: sidecar.StorageModeHosted}
	island := sidecar.StorageStoreRef{Mode: sidecar.StorageModeIsland, HolderId: &holderId}
	doneId := sidecar.NewId()
	storageMigrateTestRecord(t, store, &sidecar.SidecarMigration{
		MigrationId: doneId, Reason: sidecar.SidecarMigrationDowngrade, State: sidecar.SidecarMigrationDone,
		Source: source, Destinations: []sidecar.StorageStoreRef{island}, Destination: &island,
		Repos: []*sidecar.SidecarMigrationRepo{
			{RepoId: kept, Admin: true, ByteCount: 1000, Step: sidecar.SidecarMigrationStepFreed},
			{RepoId: skipped, Admin: true, ByteCount: 300, Step: sidecar.SidecarMigrationStepSkipped},
		},
	})
	runningId := sidecar.NewId()
	storageMigrateTestRecord(t, store, &sidecar.SidecarMigration{
		MigrationId: runningId, Reason: sidecar.SidecarMigrationDowngrade, State: sidecar.SidecarMigrationRunning,
		Source: source, Destinations: []sidecar.StorageStoreRef{island}, Destination: &island,
		Repos: []*sidecar.SidecarMigrationRepo{
			{RepoId: moving, Admin: true, ByteCount: 50, Step: sidecar.SidecarMigrationStepCopied},
		},
	})
	restarted := storageMigrateTestEngine(t, store)
	pending := restarted.Pending()
	if len(pending) != 3 {
		t.Fatalf("the bar shows %d repos", len(pending))
	}
	byRepo := map[sidecar.Id]*sidecar.SidecarMigrationBarRepo{}
	for _, repo := range pending {
		byRepo[repo.Repo.RepoId] = repo
	}
	if repo := byRepo[skipped]; repo == nil || repo.State != sidecar.SidecarMigrationDone || repo.Repo.Step != sidecar.SidecarMigrationStepSkipped {
		t.Fatalf("the skipped repo's bar: %+v", repo)
	}
	if repo := byRepo[moving]; repo == nil || repo.State != sidecar.SidecarMigrationRunning {
		t.Fatalf("the moving repo's bar: %+v", repo)
	}
	if byRepo[kept] != nil {
		t.Fatal("a freed repo shows its bar")
	}
	state = &sidecar.SidecarStorageState{}
	restarted.FillStorageStatus(state)
	if state.Migrations != 3 || state.MigrationBytes != 350 || state.Migration != string(sidecar.SidecarMigrationRunning) {
		t.Fatalf("the bar's status %+v", state)
	}
	// another source's count stands where it is the larger
	state = &sidecar.SidecarStorageState{Migrations: 5}
	restarted.FillStorageStatus(state)
	if state.Migrations != 5 {
		t.Fatalf("the bar took %d over the service's 5", state.Migrations)
	}

	// a later migration frees the skipped repo, and every migration ends done
	laterId := sidecar.NewId()
	storageMigrateTestRecord(t, store, &sidecar.SidecarMigration{
		MigrationId: laterId, Reason: sidecar.SidecarMigrationDesignated, State: sidecar.SidecarMigrationDone,
		Source: source, Destinations: []sidecar.StorageStoreRef{island}, Destination: &island,
		Repos: []*sidecar.SidecarMigrationRepo{
			{RepoId: skipped, Admin: true, ByteCount: 300, Step: sidecar.SidecarMigrationStepFreed},
		},
	})
	for _, migrationId := range []sidecar.Id{proposedId, runningId} {
		migration, err := restarted.Get(migrationId)
		if err != nil {
			t.Fatal(err)
		}
		migration.State = sidecar.SidecarMigrationDone
		for _, repo := range migration.Repos {
			repo.Step = sidecar.SidecarMigrationStepFreed
		}
		storageMigrateTestRecord(t, store, migration)
	}
	final := storageMigrateTestEngine(t, store)
	if pending := final.Pending(); len(pending) != 0 {
		t.Fatalf("the bar shows %d repos once every repo moved", len(pending))
	}
	state = &sidecar.SidecarStorageState{}
	final.FillStorageStatus(state)
	if state.Migrations != 0 || state.MigrationBytes != 0 || state.Migration != string(sidecar.SidecarMigrationDone) {
		t.Fatalf("the bar's status once done %+v", state)
	}
}

// A person who leaves the settings and the list of what their devices listen on behind, which is all the wizard lets them
// do with that list, has the bar for their files alone: each device writes its list again in the store it uses, and nothing
// would ever end a bar for it (HOME-4).
func TestStorageMigrateBarCountsNoListThatEachDeviceWritesAgain(t *testing.T) {
	store := sidecartest.NewFakeStore().Root()
	holderId, phoneId, films := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	network := sidecar.StorageStoreRef{Mode: sidecar.StorageModeNetwork, HolderId: &holderId}
	storageMigrateTestRecord(t, store, &sidecar.SidecarMigration{
		MigrationId: sidecar.NewId(), Reason: sidecar.SidecarMigrationDesignated, State: sidecar.SidecarMigrationDone,
		Source:       sidecar.StorageStoreRef{Mode: sidecar.StorageModeIsland, HolderId: &phoneId},
		Destinations: []sidecar.StorageStoreRef{network}, Destination: &network,
		Repos: []*sidecar.SidecarMigrationRepo{
			{RepoId: films, Kind: protocol.RepoKind_REPO_KIND_GENERAL, Admin: true, ByteCount: 300, Step: sidecar.SidecarMigrationStepSkipped},
			{RepoId: sidecar.NewId(), Kind: protocol.RepoKind_REPO_KIND_CONFIG, Admin: true, ByteCount: 40, Step: sidecar.SidecarMigrationStepSkipped},
			{RepoId: sidecar.NewId(), Kind: protocol.RepoKind_REPO_KIND_LISTENERS, Admin: true, ByteCount: 4, Step: sidecar.SidecarMigrationStepSkipped},
		},
	})
	engine := storageMigrateTestEngine(t, store)
	if pending := engine.Pending(); len(pending) != 1 || pending[0].Repo.RepoId != films {
		t.Errorf("the bar shows %d repos, want the films alone", len(pending))
	}
	state := &sidecar.SidecarStorageState{}
	engine.FillStorageStatus(state)
	if state.Migrations != 1 || state.MigrationBytes != 300 {
		t.Errorf("the bar's status %+v", state)
	}
}
