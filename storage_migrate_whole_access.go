//go:build !sidecar_http && !ios_extension

// What a Sidecar gives its engine for a whole move (§11.13.1's copy row; D-EVS-80, D-TEAM-36): a move down's stores are
// storage_migrate_whole_down.go's and those of one between two devices storage_migrate_whole_across.go's. A move up runs
// by storage_upgrade_run.go. Here is what both share:
//
//	repos    every repo the log of the store in use names, as this device has verified it to its newest entry
//	pushes   the config repo's pushes from version 1, which a log is handed over with, from the move's own mirror
//	switch   once every repo is freed or left behind, this device's clients take the destination, under the same Genesis,
//	         and the store it held closes, opening again only as the finished move's source

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Gives the engine the whole moves this leg can run.
func init() {
	storageMigrationWholeAccess = openStorageWholeAccess
}

// Opens both stores of a whole move; with no source needed, only what the switch asks.
func openStorageWholeAccess(ctx context.Context, sidecar *Sidecar, source StorageStoreRef, destination StorageStoreRef, sourceNeeded bool) (*StorageMigrationWholeAccess, error) {
	if err := storageWholeBuilt(source, destination); err != nil {
		return nil, err
	}
	if storagePartOf(ctx) {
		return openStorageWholePart(ctx, sidecar, source, destination, sourceNeeded)
	}
	if storageRefHosted(destination) {
		// storage_upgrade_run.go's
		return nil, errStorageMigrateWholeIncomplete
	}
	access := &StorageMigrationWholeAccess{Switch: func(ctx context.Context) error { return sidecar.switchWholeStore(ctx, destination) }}
	pushes := sidecar.pushesFrom(source)
	if pushes {
		access.Switch = func(ctx context.Context) error { return sidecar.followPushedStore(ctx, destination) }
	}
	if storageRefHosted(source) {
		access.Switch = func(ctx context.Context) error {
			if err := sidecar.switchWholeStore(ctx, destination); err != nil {
				return err
			}
			return sidecar.endHostedDesignationsLeft(ctx)
		}
	}
	if !sourceNeeded {
		access.SourceOver = sidecar.wholeStoreSwitched(destination)
		return access, nil
	}
	if storageRefHosted(source) {
		return openStorageWholeDown(ctx, sidecar, source, destination, access)
	}
	if pushes {
		return openStorageWholePush(ctx, sidecar, source, destination, access)
	}
	return openStorageWholeAcross(ctx, sidecar, source, destination, access)
}

// Every repo the log of the store in use names, as this device has verified it to its newest entry.
func (self *Sidecar) storageWholeRepos(ctx context.Context) ([]*SidecarMigrationRepo, error) {
	follower := self.ConfigFollower()
	if follower == nil || follower.Client() == nil {
		return nil, ErrSidecarActNoAuthority
	}
	client := follower.Client()
	if err := client.CatchUp(ctx); err != nil {
		return nil, err
	}
	identity, state := self.currentIdentity(), client.State()
	if identity == nil || state == nil {
		return nil, ErrSidecarActNoAuthority
	}
	return self.storageWholeReposOf(state, identity.SidecarId)
}

// Has this device join repoId's admins in the log of the store in use, for a move its person confirmed: that log takes
// it of a config writer, and in an owner-bound repo of a consented device of its owner, alone (§8.8's RepoAdmin row).
func (self *Sidecar) administerWholeRepo(ctx context.Context, repoId Id) error {
	identity := self.currentIdentity()
	if identity == nil {
		return ErrSidecarNoIdentity
	}
	return self.ConfirmedStatements(nil)(ctx, bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{
		RepoId: repoId.Bytes(), SidecarId: identity.SidecarId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD,
	})
}

// The config repo's pushes from version 1 through through, read from its store into the move's own mirror.
func readConfigHandoffPushes(ctx context.Context, from *EvsClient, migrationId Id, configRepoId Id, through uint64) ([][]byte, error) {
	mirror, err := newEvsMigrationMirror(from, configRepoId, migrationId, DefaultEvsMirrorSettings())
	if err != nil {
		return nil, err
	}
	if _, err := mirror.syncMigration(ctx); err != nil {
		return nil, err
	}
	return configHandoffPushes(ctx, mirror, configRepoId, through)
}

// The config repo's signed pushes from version 1 through through, from the move's own mirror.
func configHandoffPushes(ctx context.Context, mirror *EvsMirror, configRepoId Id, through uint64) ([][]byte, error) {
	var pushes [][]byte
	err := mirror.store.visitMigrationRefsErasureFirst(ctx, evsMigrationCopiedRefs, func(ref EvsMirrorRef) error {
		if ref.RefId == EvsErasureRefId(configRepoId) || pushes != nil {
			return nil
		}
		if ref.Version < through {
			return fmt.Errorf("%w: the config repo ends at %d, before the base's %d", ErrStorageMigrateCopy, ref.Version, through)
		}
		for version := uint64(1); version <= through; version += 1 {
			reader, err := mirror.store.Open(EvsMirrorStatementKey(ref.RefId, version))
			if err != nil {
				return fmt.Errorf("config push %d: %w", version, err)
			}
			push, err := io.ReadAll(reader)
			if err = errors.Join(err, reader.Close()); err != nil {
				return fmt.Errorf("config push %d: %w", version, err)
			}
			pushes = append(pushes, push)
		}
		return nil
	})
	return pushes, err
}

// This device's clients take a whole move's destination, and the component opens or closes the store it holds. ctx is
// the run's, for which this is the last act on a store.
func (self *Sidecar) switchWholeStore(ctx context.Context, destination StorageStoreRef) error {
	if _, err := self.CompleteStoreMoveTo(destination); err != nil {
		// the tier moved meanwhile, or the selection was not kept: the content stands at its destination
		return errors.Join(errStorageMigrateRetryPending, err)
	}
	// api's last answer still names the store that the content left
	self.followStorageLimits(storageRefHosted(destination))
	if component := self.storageComponent(); component != nil {
		// a run another device drives came through the store that closes here, whose close waits for the route's jobs
		leaveStorageMigrateDriverRoute(ctx)
		component.reconcile()
	}
	self.StorageChanged()
	return nil
}

// Whether this device's clients took a whole move's destination already, which ends its open move in the same record.
func (self *Sidecar) wholeStoreSwitched(destination StorageStoreRef) bool {
	record, err := self.storageStateRecord()
	return err == nil && !record.StoreMoveOpen && storageSameStore(self.storageKeptInUse(record), destination)
}

// Closes an open move that moved nothing: InUse stays where it is, and may move at a join or another move again.
func (self *Sidecar) abandonStoreMove() error {
	tracker := self.storeTracker()
	tracker.notifyLock.Lock()
	defer tracker.notifyLock.Unlock()
	if err := self.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.StoreMoveOpen, record.StoreArriving = false, nil
	}); err != nil {
		return err
	}
	tracker.stateLock.Lock()
	tracker.moving = false
	tracker.stateLock.Unlock()
	return nil
}
