//go:build !ios_extension && !sidecar_http

// A repo's copy (§11.13.1's copy row; §11.12's Migration's place and take rows): the destination placed arriving
// under the migration (PUT /evs/v1/repos/<id>?migration=), then rounds of the source's history into this device's
// sealed mirror of the repo (bounded history pages and ranged segment reads) and from it to the destination through
// POST .../migrate (each ref's history in version order, with the erasure ref first and slots sent in the final
// round), each round taking what
// the source wrote since the last, at most CopyRoundCount rounds while it keeps moving. Then the cut-over (POST
// .../move to MOVING on the source), after which pushes answer 409 MOVING and the device's write queue keeps them for
// the destination, and a final round, so a write the source took mid-run moves before the free.
//
// The mirror's reads are bounded by CopyRangeByteCount, inside §11.15's 4 MiB working set; a round never holds a
// segment whole (owner decision 814).

package sidecar

import (
	"context"
	"encoding/hex"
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
	if self.mergeAccess != nil {
		rename = nil
		if names := self.mergeAccess.Rename; names != nil {
			rename = func(ctx context.Context, migrationId Id, destination StorageStoreRef, repoId Id, name string) error {
				return names(ctx, clash.keptNames())
			}
		}
	}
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
	groups := self.engine.args.Groups
	if self.keys == nil && groups == nil {
		return fmt.Errorf("%w: no source for the whole move's GKM objects", ErrStorageMigrationIncomplete)
	}
	if self.mergeAccess != nil && self.mergeAccess.CreateRepo != nil {
		// the destination places no repo its own log does not name (§7.9's merge row)
		if err := self.mergeAccess.CreateRepo(ctx, self.migration.MigrationId, repo.RepoId); err != nil {
			if errors.Is(err, errStorageBringReaders) {
				return &storageMigrateClashError{reason: SidecarMigrationClashReaders, err: err}
			}
			if errors.Is(err, ErrConfigRefused) || errors.Is(err, errStorageMergeRepoDiffers) || errors.Is(err, errStorageMergePresence) {
				if met := self.meetSingleton(ctx, repo, err); met != nil {
					return met
				}
				// nothing was copied, cut or freed: this repo waits, the others go on
				return &storageMigrateClashError{reason: SidecarMigrationClashRefused, err: err}
			}
			return err
		}
	}
	call := evsPlaceCall(repo.RepoId)
	id := evsUrlId(self.migration.MigrationId)
	if self.mergeAccess != nil {
		call.path += "?migration=merge-" + id + "&source_genesis=" + hex.EncodeToString(self.migration.Source.GenesisSha256)
	} else {
		call.path += "?migration=" + id
	}
	// a merge's RepoCreate was filed just now, which a hosted store's gate may not hold yet
	if err := self.destination.Repo(repo.RepoId).callFreshAdmin(ctx, call, storageMergePlaceLagging); err != nil {
		return err
	}
	if self.keys != nil {
		if !repo.GrantsRefiled {
			if err := self.mergeAccess.RefileGrants(ctx, self.migration.MigrationId, repo.RepoId); err != nil {
				return err
			}
			repo.GrantsRefiled = true
			if err := self.save(); err != nil {
				return err
			}
		}
		groups = self.keys.Groups()
	}
	return groups(ctx, self.migration.MigrationId, self.migration.Source, *self.migration.Destination, repo.RepoId)
}

// The mirror a migration's copy rounds keep, its reads inside the working set.
func (self *storageMigrationRun) mirror(repoId Id) (*EvsMirror, error) {
	settings := DefaultEvsMirrorSettings()
	if rangeByteCount := self.engine.settings.CopyRangeByteCount; 0 < rangeByteCount && rangeByteCount < settings.ReadRangeByteCount {
		settings.ReadRangeByteCount = rangeByteCount
	}
	return newEvsMigrationMirror(self.source, repoId, self.migration.MigrationId, settings)
}

// Rounds until the source's sync takes nothing new, at most CopyRoundCount.
func (self *storageMigrationRun) copyRounds(ctx context.Context, repo *SidecarMigrationRepo) error {
	roundCount := self.engine.settings.CopyRoundCount
	if roundCount <= 0 {
		roundCount = 1
	}
	for round := 0; round < roundCount; round += 1 {
		taken, err := self.copyRoundTaking(ctx, repo, false)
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
	_, err := self.copyRoundTaking(ctx, repo, true)
	return err
}

// One round: the source into the mirror, the mirror into the destination. The answer is the versions and objects the
// sync newly took.
func (self *storageMigrationRun) copyRoundTaking(ctx context.Context, repo *SidecarMigrationRepo, final bool) (int, error) {
	mirror, err := self.mirror(repo.RepoId)
	if err != nil {
		return 0, err
	}
	sync := mirror.syncOpenMigration
	if final {
		sync = mirror.syncMigration
	}
	synced, err := sync(ctx)
	if err != nil {
		return 0, err
	}
	self.tookByteCount = synced.ByteCount
	if 0 < synced.MissingCount {
		return 0, fmt.Errorf("%w: the source did not serve %d objects its pushes name", ErrStorageMigrateCopy, synced.MissingCount)
	}
	if len(synced.LowerRefIds) != 0 {
		return 0, fmt.Errorf("%w: ref %s no longer reaches its verified mirror", ErrStorageMigrateCopy, synced.LowerRefIds[0])
	}
	if self.keys != nil {
		// what was just read may be sealed to a generation the source turned to since the last round
		if err := self.keys.follow(ctx, self.migration.MigrationId, repo.RepoId); err != nil {
			return 0, err
		}
	}
	destination := self.destination.Repo(repo.RepoId)
	replay := destination.reseedWholeMigration
	if self.mergeAccess != nil {
		replay = destination.reseedMigration
	}
	result, err := replay(ctx, mirror.Store(), repo.arrivesUnder(self.migration.MigrationId), final)
	self.arrivedVersionCount = result.ArrivedVersionCount
	if !result.Returned() {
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
	return synced.VersionCount + synced.ObjectCount, err
}

// The cut-over: the source's repo/ to moving under the migration.
func (self *storageMigrationRun) cutOver(ctx context.Context, repo *SidecarMigrationRepo) error {
	return self.move(ctx, self.source, repo.RepoId, protocol.EvsRepoState_EVS_REPO_MOVING, protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED)
}

// POST .../move on client's store.
func (self *storageMigrationRun) move(ctx context.Context, client *EvsClient, repoId Id, to protocol.EvsRepoState, movedTo protocol.EvsStoreMode) error {
	if self.mergeAccess != nil && client == self.source {
		repo := self.migration.repo(repoId)
		if repo == nil {
			return ErrStorageMigrationUnknown
		}
		var cut Id
		if repo.SourceCutId != nil {
			cut = *repo.SourceCutId
		}
		held, err := client.Repo(repoId).moveProtectedSource(ctx, self.migration.MigrationId, cut, to, movedTo)
		if err == nil && to == protocol.EvsRepoState_EVS_REPO_MOVING {
			repo.SourceCutId = &held
		}
		return err
	}
	migrationId := self.migration.MigrationId
	if client == self.destination {
		migrationId = self.migration.repo(repoId).arrivesUnder(migrationId)
	}
	return storageMigrateMove(ctx, client, migrationId, repoId, to, movedTo)
}

// POST .../move on client's store under migrationId, for a move that keeps its source's log.
func storageMigrateMove(ctx context.Context, client *EvsClient, migrationId Id, repoId Id, to protocol.EvsRepoState, movedTo protocol.EvsStoreMode) error {
	return client.Repo(repoId).callLifecycle(ctx, storageMigrateMoveCall(migrationId, repoId, to, movedTo))
}

// storageMigrateMove's call, for one try.
func storageMigrateMoveCall(migrationId Id, repoId Id, to protocol.EvsRepoState, movedTo protocol.EvsStoreMode) *evsCall {
	return &evsCall{
		route:  "POST /evs/v1/repos/{repo_id}/move",
		method: http.MethodPost,
		path:   "/evs/v1/repos/" + evsUrlId(repoId) + "/move",
		repoId: repoId,
		role:   evsScopeAdmin,
		body:   &protocol.EvsMoveRequest{MigrationId: migrationId.Bytes(), To: to, MovedTo: movedTo},
	}
}
