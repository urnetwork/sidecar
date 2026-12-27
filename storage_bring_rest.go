//go:build !ios_extension && !sidecar_http

// What a merge can't bring, said and brought later (owner decision 1593): "everything is in your network's storage" is true
// only where the merge's record names each thing that stayed, and what stayed can still come.
//
//	listed    a merge is recorded before its device leaves its own storage, and what is made there until then belongs to it
//	          too: the source's verified log is read again as the merge counts its repos
//	counted   a repo that the source can't list is left out only where nobody can miss it: it never held anything, it was
//	          deleted, or an earlier merge brought it. Any other stays in the record, skipped, with the reason
//	settings  settings that no review can show, or that this device may not sign, stay the same way
//	readers   a merge into a repo that is there is judged as a repo that is created there: before the source's cut and again
//	          before the first write
//	later     each repo that stayed can be tried again in its own ended merge, whose source this device keeps open
//	          (storage_component_source.go). It is judged as if it had never been asked, its readers among it

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// Adds what the source's log names by now to a merge that is about to count its repos, and reads again who may move those
// that have not begun.
func (self *storageMigrationRun) relistSource(ctx context.Context) error {
	if self.mergeAccess == nil || self.mergeAccess.SourceRepos == nil {
		return nil
	}
	listed, err := self.mergeAccess.SourceRepos(ctx)
	if err != nil {
		return err
	}
	for _, found := range listed {
		if repo := self.migration.repo(found.RepoId); repo != nil {
			if repo.Step == SidecarMigrationStepNone {
				repo.Admin, repo.AdminDeviceId = found.Admin, storageMigrateCloneId(found.AdminDeviceId)
			}
			continue
		}
		if found.Vault {
			// as a proposal leaves it out: a vault that holds nothing asks no question. One without its key is judged below
			if objectCount, _, err := storageMigrateCountObjects(ctx, self.source, found.RepoId); err == nil && objectCount == 0 {
				continue
			}
		}
		added := found.clone()
		added.Step = SidecarMigrationStepNone
		self.migration.Repos = append(self.migration.Repos, added)
	}
	return nil
}

// What becomes of a merge's repo that the source refused to list with refusal: left out, where nobody can miss it; skipped,
// where it can't be brought from here; else its count, where this device just finished its creation.
func (self *storageMigrationRun) judgeUnlisted(ctx context.Context, repo *SidecarMigrationRepo, refusal error) (out bool, objectCount int64, byteCount int64, err error) {
	switch {
	case IsEvsRefusal(refusal, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED), IsEvsRefusal(refusal, protocol.EvsRefusalCode_EVS_REFUSAL_SHREDDING):
		return true, 0, 0, nil
	case IsEvsRefusal(refusal, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED):
		freed, err := self.engine.freedFrom(self.migration.Source, repo.RepoId)
		if err != nil {
			return false, 0, 0, err
		}
		if freed {
			return true, 0, 0, nil
		}
		return false, 0, 0, refusal
	case !storageMigrateUnkeyed(refusal) && !self.unplacedAtSource(repo.RepoId, refusal):
		return false, 0, 0, refusal
	}
	empty, err := self.emptyAtSource(ctx, repo.RepoId, refusal)
	if empty {
		return true, 0, 0, nil
	}
	if err == nil {
		objectCount, byteCount, err = storageMigrateCountObjects(ctx, self.source, repo.RepoId)
		return false, objectCount, byteCount, err
	}
	if evs, refused := EvsErrorOf(err); !refused || evs.Status != http.StatusForbidden && !storageMigrateUnkeyed(err) {
		// an answer for now alone: the run asks again
		return false, 0, 0, err
	}
	// its keys are another device's to finish, or another store has the whole of it
	repo.Step, repo.Stayed, repo.Error = SidecarMigrationStepSkipped, StorageStaysUnfinished, err.Error()
	return false, 0, 0, nil
}

// Whether a merge out of source's log freed repoId there, which its log goes on naming.
func (self *StorageMigrationEngine) freedFrom(source StorageStoreRef, repoId Id) (bool, error) {
	migrations, err := self.List()
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(migrations, func(migration *SidecarMigration) bool {
		repo := migration.repo(repoId)
		return repo != nil && repo.Step == SidecarMigrationStepFreed && len(source.GenesisSha256) != 0 &&
			string(migration.Source.GenesisSha256) == string(source.GenesisSha256)
	}), nil
}

// Records the source's settings as left behind, with the reason.
func (self *storageMigrationRun) leaveConfig(sourceId Id, reason string, cause error) {
	left := &SidecarMigrationRepo{
		RepoId: sourceId, Kind: protocol.RepoKind_REPO_KIND_CONFIG, Admin: true, Step: SidecarMigrationStepSkipped, Stayed: reason,
	}
	if cause != nil {
		left.Error = cause.Error()
	}
	self.migration.Repos = append(self.migration.Repos, left)
}

// Whether items hold something that the destination's settings lack, but for the name of the source's own holder, which the
// network gives that device itself.
func storageBringSettingsMissing(items []*storageConfigItem, holderId Id) bool {
	return slices.ContainsFunc(items, func(item *storageConfigItem) bool {
		return !item.present && !(item.name != nil && item.name.ClientId == holderId)
	})
}

// Judges who can read repo in the repo of the destination that it goes into, before its source is cut and again before
// anything is written. A question gives a cut source back first.
func (self *storageMigrationRun) checkMergeReaders(ctx context.Context, repo *SidecarMigrationRepo, route storageMigrateRoute) error {
	if self.mergeAccess == nil || self.mergeAccess.CheckReaders == nil || route == storageMigrateRoutePrefix || repo.Kind == protocol.RepoKind_REPO_KIND_LISTENERS {
		// a prefix writes nothing, and what a device listens on is its own word in either log
		return nil
	}
	switch repo.Step {
	case SidecarMigrationStepNone, SidecarMigrationStepInventoried, SidecarMigrationStepReview, SidecarMigrationStepCut, SidecarMigrationStepForked:
	default:
		return nil
	}
	target := repo.RepoId
	if route == storageMigrateRouteMerge {
		target = storageMigrateMergeTarget(repo, self.migration.clashOfRepo(repo.RepoId))
	}
	err := self.mergeAccess.CheckReaders(ctx, self.migration.MigrationId, repo.RepoId, target)
	reason := SidecarMigrationClashReaders
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errStorageMergeRepoDiffers):
		reason = SidecarMigrationClashRefused
	case !errors.Is(err, errStorageBringReaders):
		return err
	}
	if storageMigrateSourceCut(repo.Step) {
		repo.Step = SidecarMigrationStepReopening
		if saveErr := self.save(); saveErr != nil {
			return saveErr
		}
		if restoreErr := self.restoreReopenedSource(ctx, repo); restoreErr != nil {
			return restoreErr
		}
	}
	return &storageMigrateClashError{reason: reason, err: err}
}

// Takes repoIds, which an ended merge left in its source, into that merge again, to be run by Resume: each is listed,
// counted, met and judged as before its first run, and nothing the person answered about it stands. ErrStorageMigrationState
// where the merge has not ended or brought one of them.
func (self *StorageMigrationEngine) BringSkipped(ctx context.Context, migrationId Id, repoIds []Id, origin SidecarActOrigin) (*SidecarMigration, error) {
	if err := storageMigrateConfirmed(origin); err != nil {
		return nil, err
	}
	release, err := self.claimRun(migrationId)
	if err != nil {
		return nil, err
	}
	defer release()
	migration, err := self.Get(migrationId)
	if err != nil {
		return nil, err
	}
	if migration.Whole || migration.State != SidecarMigrationDone || len(repoIds) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrStorageMigrationState, migration.State)
	}
	for _, repoId := range repoIds {
		repo := migration.repo(repoId)
		if repo == nil {
			return nil, ErrStorageMigrationUnknown
		}
		if repo.Step != SidecarMigrationStepSkipped {
			return nil, fmt.Errorf("%w: repo %s did not stay", ErrStorageMigrationState, repoId)
		}
		repo.Step = SidecarMigrationStepNone
		if repo.Kind == protocol.RepoKind_REPO_KIND_CONFIG {
			// settings are planned against the destination's, never counted
			repo.Step = SidecarMigrationStepInventoried
		}
		repo.SourceCutId, repo.ActivationDigest, repo.BoundaryFiled, repo.ListenerMergeApplied = nil, nil, false, false
		repo.ClashId, repo.SameId, repo.Forks = nil, StorageMigrateSameIdNone, nil
		repo.ReaderIds, repo.Take, repo.MismatchKey, repo.Stayed, repo.Error = nil, false, "", "", ""
	}
	migration.Clashes = slices.DeleteFunc(migration.Clashes, func(clash *SidecarMigrationClash) bool { return slices.Contains(repoIds, clash.RepoId) })
	migration.Detected, migration.NamesCarried = false, false
	migration.State, migration.Error = SidecarMigrationPaused, ""
	return migration.clone(), self.save(migration)
}
