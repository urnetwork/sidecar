//go:build !sidecar_http && !ios_extension

// What the engine does more for a whole move into a device's store, whichever way it was begun (storage_home.go;
// owner decision 1593). Four rules, over the steps that every whole move has (storage_migrate_whole.go):
//
//	fetch   every repo is copied into its mirror here before the source is asked to stop anything (homeFetch), so the time
//	        in which nobody can write is that of the last changes and of this device's own disk, not of a connection.
//	        Until then the move can be cancelled
//	freed   a store that gave a repo away takes it back only once the last of that copy is deleted, ten minutes later at the
//	        earliest. The source is asked to stop nothing before that (homeFreed), so the storage goes on where it is
//	hold    no repo opens here and none is freed at the source before every repo of the move is verified and proven
//	        (homeHolds). A stop before that leaves a source that has everything
//	proof   the source takes the freeing of a repo only after this device's proof of it (storage_home_proof.go)
//
// A repo that isn't the same after its copy is copied anew from the source, three times over, before the move says that it
// failed (storage_home_again.go). An answer that didn't come leaves the record running: the runner tries again (storage_move_run.go).

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// How often a repo that isn't the same here is copied again before the move fails.
const storageHomeCopyAgainCount = 3

// Gives a whole move into a device's store what its record needs, once.
func (self *SidecarMigration) beginHome() {
	if !self.Whole || self.Home != nil || self.Destination == nil || storageRefHosted(*self.Destination) {
		return
	}
	// the yes was to everything that the store holds. What the review of a merge's repos would ask is answered elsewhere: a
	// repo that this device may not move stops the move before the source is asked to stop anything (checkWholeRepos),
	// and a disk that is full is waited for (homeRoom)
	self.Reviewed = true
	if self.removesStoreHere() {
		// nothing is fetched or proven: the store stands here, and only the network's list of devices changes
		self.Home = &SidecarMigrationHome{Direction: StorageHomeToDevice, Stage: StorageHomeStageClear, Committed: true}
		return
	}
	self.Home = &SidecarMigrationHome{Direction: StorageHomeToDevice, Stage: StorageHomeStageFetch}
	if storageRefHosted(self.Source) {
		self.Home.Direction = StorageHomeFromServers
	}
}

// The record's part of a run that this file's rules hold for, nil for any other.
func (self *storageMigrationRun) home() *SidecarMigrationHome {
	if self.whole == nil {
		return nil
	}
	return self.migration.Home
}

// Copies every repo of the move into its mirror while the source is in use, and once more what came in meanwhile, then
// records that the change-over begins.
func (self *storageMigrationRun) homeFetch(ctx context.Context) error {
	home := self.home()
	if home == nil || home.Stage != StorageHomeStageFetch {
		return nil
	}
	if self.migration.LogHandedOver {
		home.Stage, home.Committed = StorageHomeStageArrive, true
		return self.save()
	}
	if home.Enclave != nil {
		return self.enclaveArrives(ctx)
	}
	for _, again := range []bool{false, true} {
		for _, repo := range self.migration.Repos {
			row := home.repo(repo.RepoId)
			if row.Fetched && !again || repo.Finished() || repo.Unplaced {
				continue
			}
			if err := self.homeFetchRepo(ctx, repo, row); err != nil {
				return err
			}
		}
	}
	if err := self.homeFreed(ctx); err != nil {
		return err
	}
	// from here the source may have stopped, whatever becomes of this process
	home.Stage, home.Committed = StorageHomeStageArrive, true
	return self.save()
}

// Whether the store here can take each repo now: errStorageWholeStillFreeing while it still deletes a copy that it gave away
// earlier. The runner tries again meanwhile.
func (self *storageMigrationRun) homeFreed(ctx context.Context) error {
	if self.whole.StillFrees == nil {
		return nil
	}
	for _, repo := range self.migration.Repos {
		if repo.Finished() || repo.Unplaced {
			continue
		}
		frees, err := self.whole.StillFrees(ctx, repo.RepoId)
		if err == nil && frees {
			err = errStorageWholeStillFreeing
		}
		if err != nil {
			return errors.Join(errStorageMigrateRetryPending, err)
		}
	}
	return nil
}

// Copies one repo into its mirror on this device before the source is asked to stop anything, saving how far it got.
func (self *storageMigrationRun) homeFetchRepo(ctx context.Context, repo *SidecarMigrationRepo, row *SidecarMigrationHomeRepo) error {
	mirror, err := self.mirror(repo.RepoId)
	if err != nil {
		return err
	}
	if !row.Fetched {
		// a run that was cut off left a part of it
		held, err := mirror.heldByteCount()
		if err != nil {
			return err
		}
		row.FetchedByteCount = held
		saved := held
		mirror.copied = func(byteCount int64) error {
			row.FetchedByteCount += byteCount
			if row.FetchedByteCount-saved < storageHomeProgressByteCount {
				return nil
			}
			saved = row.FetchedByteCount
			return self.save()
		}
	}
	if _, err := mirror.syncMigration(ctx); err != nil {
		empty, err := self.emptyAtSource(ctx, repo.RepoId, err)
		if err == nil && !empty {
			_, err = mirror.syncMigration(ctx)
		}
		if err != nil {
			return fmt.Errorf("repo %s, its first copy: %w", repo.RepoId, err)
		}
	}
	if row.Fetched {
		return nil
	}
	row.Fetched, row.FetchedByteCount = true, repo.ByteCount
	if err := self.save(); err != nil {
		return err
	}
	return self.barrier(ctx, StorageMigrateBarrierFetched, repo.RepoId)
}

// How much is copied between two records of a repo's progress.
const storageHomeProgressByteCount = 32 << 20

// Whether repo waits for the others: closed and proven, or, in an enclave, open there and still kept here.
func (self *storageMigrationRun) homeHolds(repo *SidecarMigrationRepo) bool {
	home, holds := self.home(), SidecarMigrationStepVerified
	if self.homeKeeps() {
		holds = SidecarMigrationStepActivated
	}
	return home != nil && home.Stage != StorageHomeStageClear && repo.Step == holds
}

// The step to verified: the copy's comparison, and for a move into a device's store the source's word on it.
func (self *storageMigrationRun) homeVerify(ctx context.Context, repo *SidecarMigrationRepo) error {
	home := self.home()
	if home == nil {
		return self.verify(ctx, repo)
	}
	key, err := self.prove(ctx, repo.RepoId)
	if err != nil {
		return err
	}
	if key != "" {
		return self.homeCopyAgain(repo, key)
	}
	home.repo(repo.RepoId).Proven = true
	// the store here holds it whole now, and a phone has no space for both
	return self.homeForget(repo.RepoId)
}

// Takes the repo's mirror away, whose objects the source has as long as it waits.
func (self *storageMigrationRun) homeForget(repoId Id) error {
	mirror, err := self.mirror(repoId)
	if err != nil {
		return err
	}
	return mirror.Store().Forget()
}

// Drops what was fetched of each repo that isn't among repos any more, since it was deleted meanwhile: restored, it is
// fetched anew.
func (self *storageMigrationRun) homeLeaves(repos []*SidecarMigrationRepo) error {
	home := self.home()
	if home == nil {
		return nil
	}
	for _, held := range self.migration.Repos {
		if storageWholeLists(repos, held.RepoId) {
			continue
		}
		if err := self.homeForget(held.RepoId); err != nil {
			return err
		}
		home.Repos = slices.DeleteFunc(home.Repos, func(row *SidecarMigrationHomeRepo) bool { return row.RepoId == held.RepoId })
	}
	return nil
}

// Lets the repos open here and go at the source, once each of the move is proven. True says that the steps go on.
func (self *storageMigrationRun) homeClears(ctx context.Context) (bool, error) {
	home := self.home()
	if home == nil || home.Stage == StorageHomeStageClear {
		return false, nil
	}
	for _, repo := range self.migration.Repos {
		if repo.Finished() || self.homeHolds(repo) && home.repo(repo.RepoId).Proven {
			continue
		}
		return false, errors.Join(errStorageMigrateRetryPending, fmt.Errorf("%w: a repo at %q", ErrStorageMigrationState, repo.Step))
	}
	home.Stage = StorageHomeStageClear
	if err := self.save(); err != nil {
		return false, err
	}
	return true, self.barrier(ctx, StorageMigrateBarrierProven, Id{})
}

// The barriers of this file: a repo copied while its source is in use, and every repo proven, none freed.
const (
	StorageMigrateBarrierFetched StorageMigrateBarrier = "fetched"
	StorageMigrateBarrierProven  StorageMigrateBarrier = "proven"
)

// How a run of such a move that didn't come to its end leaves the record. False for what the engine records itself.
func (self *storageMigrationRun) homeEnded(ctx context.Context, err error) (bool, error) {
	home := self.home()
	if home == nil || err == nil || ctx.Err() != nil {
		return false, nil
	}
	return self.migration.homeEnded(err, self.save)
}

// What a chosen move does with an error that ends a run: whether it was dealt with here, and what saving it came to.
func (self *SidecarMigration) homeEnded(err error, save func() error) (bool, error) {
	home := self.Home
	switch {
	case self.removesStoreHere():
		return false, nil
	case errors.Is(err, errStorageEnclaveRestart):
		// the runner says what it waits for
		return true, errors.Join(err, save())
	case home.part() && IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED):
		// a copy is hidden there under an id that nobody here knows
		home.GivesBack, self.State, self.Error = true, SidecarMigrationFailed, err.Error()
		return true, errors.Join(err, save())
	case errors.Is(err, ErrStorageMigrationHandoverRefused):
		// the source goes on as before, and what was fetched stays for the person's next try
		home.Stage, home.Committed = StorageHomeStageFetch, false
		self.State, self.Error = SidecarMigrationFailed, err.Error()
		return true, errors.Join(err, save())
	case (errors.Is(err, errStorageWholeReposChanged) || !home.part() && storageRepoDeleted(err)) && !self.LogHandedOver:
		// so does it here: the next run lists the repos again, without one that was deleted while it was counted or fetched,
		// and fetches those that are new
		home.Stage, home.Committed = StorageHomeStageFetch, false
		return true, errors.Join(errStorageHomeAgain, err, save())
	case errors.Is(err, errStorageMigrateRetryPending), errors.Is(err, errStorageMigrateSourcePending),
		errors.Is(err, errStorageMigrateActivationChanged), errors.Is(err, ErrStorageStoreUnreachable), errors.Is(err, ErrStorageDiskFull), StoreUnanswered(err):
		return true, errors.Join(errStorageHomeAgain, err, save())
	}
	return false, nil
}

// Whether a store answered that the repo was deleted there.
func storageRepoDeleted(err error) bool {
	return IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED) || IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_SHREDDING)
}

// A move whose stores didn't open, as homeEnded. False for a move of another kind.
func (self *StorageMigrationEngine) homeUnopened(migration *SidecarMigration, cause error) (bool, error) {
	if migration.Home == nil {
		return false, nil
	}
	save := func() error { return self.save(migration) }
	if handled, err := migration.homeEnded(cause, save); handled {
		return true, err
	}
	migration.State, migration.Error = SidecarMigrationFailed, cause.Error()
	return true, errors.Join(cause, save())
}

// Whether the store that arrives here has no space for a repo's copy: the runner waits for it, and asks nobody.
func (self *storageMigrationRun) homeRoom(err error) error {
	if self.home() == nil || !storageMigrateRoomRefusal(err) {
		return nil
	}
	return errors.Join(errStorageMigrateRetryPending, ErrStorageDiskFull, err)
}

// Takes back a move that isn't committed: the mirrors go, which lie in mirrors, the evs client's store, then the record.
// It asks no other store, which may be away for good.
func (self *StorageMigrationEngine) cancelHome(mirrors SidecarStore, migrationId Id) error {
	release, err := self.claimRun(migrationId)
	if err != nil {
		return err
	}
	defer release()
	migration, err := self.Get(migrationId)
	if errors.Is(err, ErrStorageMigrationUnknown) {
		return nil
	}
	if err != nil {
		return err
	}
	if !migration.HomeCancels() {
		return ErrStorageHomeCommitted
	}
	for _, repo := range migration.Repos {
		store, err := evsMigrationMirrorStore(mirrors, repo.RepoId, migrationId)
		if err != nil {
			return err
		}
		if err := store.Forget(); err != nil {
			return err
		}
	}
	return self.forget(migrationId)
}

// Records the start of a pending whole move into destinationId, which the runner then makes (storage_move_run.go).
// Nothing has moved. home changes what the record says of itself, nil for nothing.
func (self *StorageMigrationEngine) beginWhole(migrationId Id, destinationId Id, home func(home *SidecarMigrationHome)) (*SidecarMigration, error) {
	release, err := self.claimRun(migrationId)
	if err != nil {
		return nil, err
	}
	defer release()
	migration, err := self.Get(migrationId)
	if err != nil {
		return nil, err
	}
	if !migration.Whole {
		return nil, fmt.Errorf("%w: not a whole move", ErrStorageMigrationState)
	}
	if err := migration.wholeRefusal(); err != nil {
		return nil, err
	}
	if err := self.begin(migration, destinationId, home); err != nil {
		return nil, err
	}
	return migration.clone(), nil
}

// The bytes of the source's objects that the mirror holds.
func (self *EvsMirror) heldByteCount() (int64, error) {
	entries, err := self.store.store.List("")
	if err != nil {
		return 0, err
	}
	byteCount := int64(0)
	for _, entry := range entries {
		byteCount += entry.ByteCount
	}
	return byteCount, nil
}
