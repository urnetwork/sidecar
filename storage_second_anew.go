//go:build !sidecar_http && !ios_extension

// A second device's hidden copy that no longer matches the repo here, because something was erased here since its first
// round or somebody was removed (storage_upgrade_second.go). A copy only ever gains, and its keys are formed once, so it's
// taken back at the hosted store and made anew: before the merge entry only, with the repo in use here all the while, and at
// most HostedMergeCopyMaxCount times. Then the move ends and names the repo.
//
//	noted     the record says that the copy is given up, before the hosted store is asked
//	taken     the hosted store gives it up. It refuses once the merge entry stands
//	anew      the record names the next id (NextHostedMergeArrivalId), and the repo goes through the stages from its entry on,
//	          since who may read it can be what changed. The hosted store takes it once nothing of the last copy is left,
//	          about ten minutes later

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/urnetwork/sidecar/protocol"
)

// A hidden copy isn't the closed repo here, by the first key that differs, "gkm" for the repo's keys.
type storageSecondMismatchError struct {
	repo *SidecarMigrationRepo
	key  string
}

// See error.
func (self *storageSecondMismatchError) Error() string {
	return fmt.Sprintf("%s: repo %s: %s", ErrStorageMigrateMismatch, self.repo.RepoId, self.key)
}

// The refusal beneath, where one is.
func (self *storageSecondMismatchError) Unwrap() error {
	return ErrStorageMigrateMismatch
}

// The id that the repo's hidden copy arrives under: the move's own, or a later copy's.
func (self *storageSecondRun) arrivalId(repo *SidecarMigrationRepo) Id {
	if repo.ArrivalId != nil {
		return *repo.ArrivalId
	}
	return self.migration.MigrationId
}

// The steps of one repo, under the id that its hidden copy arrives by. open has made both sides.
func (self *storageSecondRun) moveOf(repo *SidecarMigrationRepo) *storageMigrationRun {
	if repo.ArrivalId == nil {
		return self.move
	}
	migration := *self.migration
	migration.MigrationId, migration.Repos = *repo.ArrivalId, []*SidecarMigrationRepo{repo}
	move := *self.move
	move.migration, move.recorded = &migration, self.migration
	return &move
}

// The id that the next copy arrives under after the one at arrivalId, nil for the move's own; false after the last.
func storageSecondNextArrival(moveId Id, arrivalId *Id) (Id, bool) {
	copyId := moveId
	for range HostedMergeCopyMaxCount {
		nextId := NextHostedMergeArrivalId(copyId)
		if arrivalId == nil || copyId == *arrivalId {
			return nextId, true
		}
		copyId = nextId
	}
	return Id{}, false
}

// Notes that the repo's copy is given up, and begins again at its entry. cause, which ends the move, where the last copy
// that may be made doesn't match either. The store here is in use.
func (self *storageSecondRun) copyAnew(repo *SidecarMigrationRepo, key string, cause error) error {
	repo.MismatchKey = key
	if _, ok := storageSecondNextArrival(self.migration.MigrationId, repo.ArrivalId); !ok {
		return cause
	}
	repo.GivenUp = true
	return self.begin(StorageMoveStageWait)
}

// Has the hosted store take back the repo's hidden copy, as often as it's asked, and records the next one's id.
func (self *storageSecondRun) takeCopyBack(ctx context.Context, repo *SidecarMigrationRepo) error {
	nextId, ok := storageSecondNextArrival(self.migration.MigrationId, repo.ArrivalId)
	if !ok || self.migration.Second.Closed || self.migration.Second.Given || self.sent() {
		return fmt.Errorf("%w: a hidden copy is taken back only while the store here is in use", ErrStorageMigrationState)
	}
	move := self.moveOf(repo)
	err := move.move(ctx, move.destination, repo.RepoId, protocol.EvsRepoState_EVS_REPO_MOVED, storageMigrateStoreMode(self.migration.Source.Mode))
	if refusal, ok := EvsErrorOf(err); ok && refusal.Status == http.StatusConflict {
		// a server that doesn't take such a copy back
		return errors.Join(&storageSecondMismatchError{repo: repo, key: repo.MismatchKey}, err)
	}
	if err != nil && !storageUpgradeNoRepo(err) {
		return err
	}
	// first, since what is missing may be the room that it takes
	dropErr := move.dropCopy(repo.RepoId)
	repo.ArrivalId, repo.Step, repo.GivenUp, repo.MismatchKey = &nextId, SidecarMigrationStepNone, false, ""
	repo.GrantsRefiled, repo.BoundaryFiled, repo.ActivationDigest = false, false, nil
	return errors.Join(self.save(), dropErr)
}
