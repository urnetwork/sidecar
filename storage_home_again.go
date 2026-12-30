//go:build !sidecar_http && !ios_extension

// A repo that isn't the same here as at the source is copied again (storage_home_engine.go's proof row). An arrival only
// ever gains: a push that it answered is never sent again, and an object that it stored is never replaced, so a damaged
// one would stay. The copy here is therefore given up whole, as that of a move upward is at our servers
// (storage_second_anew.go), and the repo arrives again:
//
//	noted  the record says that the copy is given up, before the store here is asked
//	taken  the store here gives it up under the id that it arrived by, and frees what it holds
//	anew   the record names the next arrival's id. What was read from the source goes too, since it may be what is damaged,
//	       and is read again. The store here takes the arrival once nothing of the last copy is left
//
// The source knows nothing of it: it stays stopped under the move's own id, and what it took as proven stays proven, since
// each of those rows is compared again before the repo opens here.

package sidecar

import (
	"context"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
)

// The id that the repo arrives under at the destination of the move migrationId: the move's own, or a later copy's.
func (self *SidecarMigrationRepo) arrivesUnder(migrationId Id) Id {
	if self != nil && self.ArrivalId != nil {
		return *self.ArrivalId
	}
	return migrationId
}

// Notes that the repo's copy here is given up since key differs, or for what the copy can't take. The answer waits for the
// runner's next try; after storageHomeCopyAgainCount copies it is the move's end, and the person's next try begins with a
// new copy and the count at its start.
func (self *storageMigrationRun) homeCopyAgain(repo *SidecarMigrationRepo, key string) error {
	row := self.home().repo(repo.RepoId)
	row.GivenUp, row.Proven = true, false
	repo.Step = SidecarMigrationStepCut
	mismatch := fmt.Errorf("%w: %s", ErrStorageMigrateMismatch, key)
	if storageHomeCopyAgainCount <= row.CopyAgainCount {
		copyCount := row.CopyAgainCount + 1
		row.CopyAgainCount = 0
		return errors.Join(fmt.Errorf("%w: %s differs after %d copies", ErrStorageMigrateMismatch, key, copyCount), self.save())
	}
	row.CopyAgainCount += 1
	return errors.Join(errStorageMigrateRetryPending, mismatch, self.save())
}

// Has the store here give up the repo's copy where the record says so, as often as it is asked, and names the next one's id.
func (self *storageMigrationRun) homeArrivesAnew(ctx context.Context, repo *SidecarMigrationRepo) error {
	home := self.home()
	if home == nil || !home.repo(repo.RepoId).GivenUp {
		return nil
	}
	err := self.move(ctx, self.destination, repo.RepoId, protocol.EvsRepoState_EVS_REPO_MOVED, storageMigrateStoreMode(self.migration.Source.Mode))
	if err != nil && !storageUpgradeNoRepo(err) {
		return err
	}
	// first, since what is missing may be the room that it takes
	dropErr := self.dropCopy(repo.RepoId)
	arrivalId := NewId()
	repo.ArrivalId = &arrivalId
	home.repo(repo.RepoId).GivenUp = false
	return errors.Join(self.save(), dropErr)
}

// Whether the store here still deletes the copy that was given up: the runner asks again.
func (self *storageMigrationRun) homeStillFrees(err error) error {
	if self.home() == nil || !errors.Is(err, errStorageWholeStillFreeing) {
		return err
	}
	return errors.Join(errStorageMigrateRetryPending, err)
}
