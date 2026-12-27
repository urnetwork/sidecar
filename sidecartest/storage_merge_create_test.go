//go:build !ios_extension && !sidecar_http

package sidecartest

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/protocol"
)

// A merge files the repo's creation in the destination's log before the destination places anything (§7.9's merge
// row). A log that refuses it stops that repo as a refused clash with its source untouched, and a retry moves it. This
// device's own clients hear of the repo once, as the destination begins to serve it (HOME-7).
func TestStorageMergeCreatesTheRepoBeforeItsPlaceAndWaitsOnARefusal(t *testing.T) {
	world := newMigrateWorld(t)
	refused := true
	created := 0
	movedRepoIds := []sidecar.Id{}
	world.keys = &migrateWorldKeys{
		world: world, sourceGenesis: sha256.Sum256([]byte("source Genesis")),
		holder: sidecar.GkmHolder{Kind: sidecar.GkmHolderLeaf, Id: world.writer.signer.SidecarId.Bytes()},
		createRepo: func(ctx context.Context, migrationId sidecar.Id, repoId sidecar.Id) error {
			if migrationId != world.migrationId || repoId != world.repoId {
				return fmt.Errorf("the creation names %s of %s", repoId, migrationId)
			}
			if _, err := world.destination.cluster.Head(ctx, evsservice.RepoKey(repoId)); !errors.Is(err, sidecar.ErrBlobNotFound) {
				return fmt.Errorf("the destination placed the repo before its creation: %v", err)
			}
			created += 1
			if refused {
				return fmt.Errorf("%w: the destination's log", sidecar.ErrConfigRefused)
			}
			return nil
		},
		moved: func(ctx context.Context, repoId sidecar.Id) {
			if state := world.repoState(world.destination); state != protocol.EvsRepoState_EVS_REPO_ACTIVE {
				t.Errorf("this device's clients heard of a repo that is %s at the destination", state)
			}
			movedRepoIds = append(movedRepoIds, repoId)
		},
	}
	engine := world.engine(nil)
	world.proposeMerge(engine)
	migration, err := engine.Start(world.ctx, world.migrationId, world.holderId, sidecar.SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	if migration.State != sidecar.SidecarMigrationClashed || len(migration.Clashes) != 1 ||
		migration.Clashes[0].Reason != sidecar.SidecarMigrationClashRefused || migration.Clashes[0].RepoId != world.repoId {
		t.Fatalf("a refused creation left the migration %s with %+v", migration.State, migration.Clashes)
	}
	if state := world.repoState(world.source); state != protocol.EvsRepoState_EVS_REPO_ACTIVE {
		t.Fatalf("the source of a refused repo is %s", state)
	}
	if _, err := world.destination.cluster.Head(world.ctx, evsservice.RepoKey(world.repoId)); !errors.Is(err, sidecar.ErrBlobNotFound) {
		t.Fatalf("the destination holds a repo its log refused: %v", err)
	}
	if len(movedRepoIds) != 0 {
		t.Fatalf("this device's clients heard of a repo that did not move: %v", movedRepoIds)
	}
	refused = false
	migration, err = engine.Resolve(world.ctx, world.migrationId, world.repoId, sidecar.SidecarMigrationRetry, sidecar.SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	if created != 2 {
		t.Fatalf("the creation was filed %d times", created)
	}
	world.checkMoved(migration, migrateWorldPaths())
	if !slices.Equal(movedRepoIds, []sidecar.Id{world.repoId}) {
		t.Fatalf("this device's clients heard of the moved repos %v", movedRepoIds)
	}
}
