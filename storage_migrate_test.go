//go:build !ios_extension && !sidecar_http

// The migration engine's own rules (storage-migrate-engine), apart from any store: a proposal's checks, the record a
// restarted engine reads, a person's act alone, a pause of a migration with no run, the bar, the settings' defaults
// and a whole move failing closed. The moves themselves are sidecartest's (storage_world_test.go).

package sidecar_test

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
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
	if _, err := engine.ProposeWhole(t.Context(), storageMigrateTestProposal(sidecar.NewId())); !errors.Is(err, sidecar.ErrStorageMigrationIncomplete) {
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
