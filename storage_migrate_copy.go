// A repo's copy (§11.13.1's copy row; §11.12's Migration's place and take rows): the destination placed arriving
// under the migration (PUT /evs/v1/repos/<id>?migration=), then rounds of the source's history into this device's
// mirror of the repo (EvsMirror.Sync, which streams segments a range at a time) and from it to the destination through
// POST .../migrate (EvsRepo.Reseed with MigrationId: the erasure ref first so every ERASE goes before any slot, each
// ref's history in version order with its segments PUT streamed from the mirror, slots last), each round taking what
// the source wrote since the last, at most CopyRoundCount rounds while it keeps moving. Then the cut-over (POST
// .../move to MOVING on the source), after which pushes answer 409 MOVING and the device's write queue keeps them for
// the destination, and a final round, so a write the source took mid-run moves before the free.
//
// The mirror's reads are bounded by CopyRangeByteCount, inside §11.15's 4 MiB working set; a round never holds a
// segment whole (owner decision 814).

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/urnetwork/sidecar/protocol"
)

// A copy round that the destination did not take whole.
var ErrStorageMigrateCopy = errors.New("storage: the destination did not take the repo's history whole")

// Keep both's rename (§11.12's clash rows, D-UI-6): the source's repo given its clash's kept name, "notes (Pixel)",
// before its place, so the destination never holds two of one kind and name. An engine with no rename reopens the
// clash without keep both, as a refused merge does.
func (self *storageMigrationRun) rename(ctx context.Context, repo *SidecarMigrationRepo) error {
	clash := self.migration.clashOfRepo(repo.RepoId)
	if clash == nil || clash.KeepBothName == "" {
		return fmt.Errorf("%w: keep both with no kept name", ErrStorageMigrationState)
	}
	if storageMigrateIsGroupInbox(self.source, repo.RepoId) {
		return self.reopen(ctx, repo, SidecarMigrationKeepBoth, fmt.Errorf("%w: a group inbox is a singleton", ErrStorageMergeRefused))
	}
	rename := self.engine.args.Rename
	if rename == nil {
		return self.reopen(ctx, repo, SidecarMigrationKeepBoth, fmt.Errorf("%w: no rename on this engine", ErrStorageMergeRefused))
	}
	err := rename(ctx, self.migration.MigrationId, *self.migration.Destination, repo.RepoId, clash.KeepBothName)
	if errors.Is(err, ErrStorageMergeRefused) || errors.Is(err, ErrStorageMergeConflict) {
		return self.reopen(ctx, repo, SidecarMigrationKeepBoth, err)
	}
	return err
}

// The destination's arrival of the repo under the migration: a retry finds its own arrival and answers 200.
func (self *storageMigrationRun) place(ctx context.Context, repo *SidecarMigrationRepo) error {
	call := evsPlaceCall(repo.RepoId)
	call.path += "?migration=" + evsUrlId(self.migration.MigrationId)
	if err := self.destination.Repo(repo.RepoId).callLifecycle(ctx, call); err != nil {
		return err
	}
	groups := self.engine.args.Groups
	if groups == nil {
		return fmt.Errorf("%w: the repo's gkm objects (no groups copy)", ErrStorageMigrationIncomplete)
	}
	return groups(ctx, self.migration.MigrationId, self.migration.Source, *self.migration.Destination, repo.RepoId)
}

// The mirror a migration's copy rounds keep, its reads inside the working set.
func (self *storageMigrationRun) mirror(repoId Id) (*EvsMirror, error) {
	settings := DefaultEvsMirrorSettings()
	if rangeByteCount := self.engine.settings.CopyRangeByteCount; 0 < rangeByteCount && rangeByteCount < settings.ReadRangeByteCount {
		settings.ReadRangeByteCount = rangeByteCount
	}
	return NewEvsMirror(self.source, repoId, settings)
}

// Rounds until the source's sync takes nothing new, at most CopyRoundCount.
func (self *storageMigrationRun) copyRounds(ctx context.Context, repo *SidecarMigrationRepo) error {
	roundCount := self.engine.settings.CopyRoundCount
	if roundCount <= 0 {
		roundCount = 1
	}
	for round := 0; round < roundCount; round += 1 {
		taken, err := self.copyRoundTaking(ctx, repo)
		if err != nil {
			return err
		}
		if taken == 0 && 0 < round {
			return nil
		}
	}
	return nil
}

// One round, as the final one after the cut-over.
func (self *storageMigrationRun) copyRound(ctx context.Context, repo *SidecarMigrationRepo) error {
	_, err := self.copyRoundTaking(ctx, repo)
	return err
}

// One round: the source into the mirror, the mirror into the destination. The answer is the versions and objects the
// sync newly took.
func (self *storageMigrationRun) copyRoundTaking(ctx context.Context, repo *SidecarMigrationRepo) (int, error) {
	mirror, err := self.mirror(repo.RepoId)
	if err != nil {
		return 0, err
	}
	synced, err := mirror.Sync(ctx)
	if err != nil {
		return 0, err
	}
	if 0 < synced.MissingCount {
		return 0, fmt.Errorf("%w: the source did not serve %d objects its pushes name", ErrStorageMigrateCopy, synced.MissingCount)
	}
	result, err := self.destination.Repo(repo.RepoId).Reseed(ctx, &EvsReseedArgs{MigrationId: self.migration.MigrationId, Mirror: mirror.Store()})
	if err != nil {
		return 0, err
	}
	if !result.Whole() {
		for _, ref := range result.Refs {
			if ref.Stopped != nil {
				return 0, fmt.Errorf("%w: ref %s stopped at %d of %d: %w", ErrStorageMigrateCopy, ref.RefId, ref.Version, ref.MirrorVersion, ref.Stopped)
			}
		}
		for _, slot := range result.Slots {
			if slot.Refused != nil {
				return 0, fmt.Errorf("%w: slot %s: %w", ErrStorageMigrateCopy, slot.SlotId, slot.Refused)
			}
		}
	}
	return synced.VersionCount + synced.ObjectCount, nil
}

// The cut-over: the source's repo/ to moving under the migration.
func (self *storageMigrationRun) cutOver(ctx context.Context, repo *SidecarMigrationRepo) error {
	return self.move(ctx, self.source, repo.RepoId, protocol.EvsRepoState_EVS_REPO_MOVING, protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED)
}

// POST .../move on client's store.
func (self *storageMigrationRun) move(ctx context.Context, client *EvsClient, repoId Id, to protocol.EvsRepoState, movedTo protocol.EvsStoreMode) error {
	call := &evsCall{
		route:  "POST /evs/v1/repos/{repo_id}/move",
		method: http.MethodPost,
		path:   "/evs/v1/repos/" + evsUrlId(repoId) + "/move",
		repoId: repoId,
		role:   evsScopeAdmin,
		body:   &protocol.EvsMoveRequest{MigrationId: self.migration.MigrationId.Bytes(), To: to, MovedTo: movedTo},
	}
	return client.Repo(repoId).callLifecycle(ctx, call)
}
