//go:build !ios_extension && !sidecar_http

// A repo's verification, activation and free (§11.13.1's verify row; §11.12's Migration's cut row): the destination's
// objects against the source's list by SHA-256, both lists walked a page at a time in key order, so neither is held
// whole and no object's bytes are read here. An object the destination lacks or holds with other bytes stops that repo
// as a clash naming the object, the source moved back to active (POST .../move to ACTIVE) and otherwise untouched;
// nothing a clash stops, or the person skips, is freed. A match moves the source's repo to moved naming the
// destination's mode, which frees its objects by the shred's phases under the migration's id (evsservice/shred.go).
//
// A device uploads a push's segments and map parts before the push, so the source may hold some whose push it refused, as
// it refuses every one once the repo is moving, until its collection takes them. evs files a push's slots before the head
// they go with, so a push that lost its head to another device's leaves its slots too, which no collection takes. No
// version names any of these, so they are no part of the history that moves and the compare passes them over: those the
// destination lacks that the move's mirror, caught up to the source's heads once more, holds neither as an object nor
// staged in a push's record.
//
// What the source still keeps staged in a push's record is in no list of its own. The mirror noted each such segment, and
// the destination has to hold every one that was not replaced (storage_migrate_staged.go).
//
// A merge's copy is held to its source in both directions, since what was erased at the source has to be gone there too.
// Two differences are none:
//
//	staged     a small versionless version's segment, which its source keeps staged in the push's record until evacuation
//	           and the destination holds as an upload from the re-seed on
//	replaced   a versionless version's segment, or a versionless path's slot, that no version of the history names any
//	           more, by the replay's own rows (migrationReplaced). Each store lets go of it by itself, a minute after the
//	           replacement came to it, or with its sweep. So a file that is replaced while it is copied is held by one of
//	           the two alone for a while, whichever that is
//
// Anything else that the source does not have stops the repo.
//
// The destination stays arriving while its admin lists it for verification. Each signed statement is compared byte
// for byte via its SHA-256, as are the path maps, reseed markers, segments and slots.
//
// A copy in a store of the network's own is proven to the source too, whatever kind of move brought it there
// (storage_home_proof.go; §11.13.1's proof row, owner decision 1593): the hosted store refuses to let a repo go on the
// mover's word alone. A merge into another log has its source's own cut instead.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A verification's mismatch.
var ErrStorageMigrateMismatch = errors.New("storage: the destination's object differs from the source's")

// See the file header.
func (self *storageMigrationRun) verify(ctx context.Context, repo *SidecarMigrationRepo) error {
	compare := self.compare
	if self.mergeAccess == nil && !storageRefHosted(*self.migration.Destination) {
		compare = self.prove
	}
	key, err := compare(ctx, repo.RepoId)
	if err != nil {
		return err
	}
	if key == "" {
		return nil
	}
	return self.migrateMismatch(ctx, repo, key)
}

// Returns a mismatching repo to active at its source, then records the clash.
func (self *storageMigrationRun) migrateMismatch(ctx context.Context, repo *SidecarMigrationRepo, key string) error {
	repo.MismatchKey = key
	// the source untouched: back to active, its pushes taken again
	if err := self.move(ctx, self.source, repo.RepoId, protocol.EvsRepoState_EVS_REPO_ACTIVE, protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED); err != nil {
		return err
	}
	return &storageMigrateClashError{reason: SidecarMigrationClashMismatch, err: fmt.Errorf("%w: %s", ErrStorageMigrateMismatch, key)}
}

// The first key of repoId whose copy differs, "" for none.
func (self *storageMigrationRun) compare(ctx context.Context, repoId Id) (string, error) {
	mirror, err := self.mirror(repoId)
	if err != nil {
		return "", err
	}
	// a mirror that lost what it held must not pass for one whose source names nothing
	synced, err := mirror.syncMigration(ctx)
	if err != nil {
		return "", err
	}
	if 0 < synced.MissingCount {
		return "", fmt.Errorf("%w: the source did not serve %d objects its pushes name", ErrStorageMigrateCopy, synced.MissingCount)
	}
	var extra func(object *protocol.EvsListedObject) (bool, error)
	if self.mergeAccess != nil {
		extra = func(object *protocol.EvsListedObject) (bool, error) {
			return storageMigrateCarriedApart(object, mirror.store)
		}
	}
	return storageMigrateCompare(ctx, self.source, self.destination, repoId, self.stagedCheck(mirror), self.mergeAccess != nil, extra, func(key string) (bool, error) {
		object, err := ParseEvsMirrorName(key)
		if err != nil || object.Family != EvsMirrorSegments && object.Family != EvsMirrorMapParts && object.Family != EvsMirrorSlots {
			return false, nil
		}
		return mirror.store.migrationMayLack(object)
	}, func(*protocol.EvsListedObject) error { return nil })
}

// The check of what the source holds staged and lists nowhere.
func (self *storageMigrationRun) stagedCheck(mirror *EvsMirror) *storageStagedCheck {
	return &storageStagedCheck{store: mirror.store, chunkCount: self.engine.settings.StagedChunkCount}
}

// Whether an object that only a merge's destination lists is content of the history that moved all the same: a segment
// whose bytes are the ones its id names and which the source holds staged, or one that the history has replaced, or a
// replaced slot. See the file header.
func storageMigrateCarriedApart(object *protocol.EvsListedObject, history *EvsMirrorStore) (bool, error) {
	key, err := ParseEvsMirrorName(object.GetKey())
	if err != nil || key.Family == EvsMirrorSegments && !bytes.Equal(key.ObjectId, object.GetSha256()) {
		return false, nil
	}
	if key.Family == EvsMirrorSegments {
		if staged, err := history.migrationStaged(key.ObjectId); err != nil || staged {
			return staged, err
		}
	}
	return history.migrationReplaced(key)
}

// Whether a copy may lack the object under key, which the source lists. The mirror holds what the versions name, as an object
// or staged in a push's record: one that it lacks no version names, and one that the history has replaced none does any
// more.
func (self *EvsMirrorStore) migrationMayLack(key EvsMirrorKey) (bool, error) {
	held, err := self.migrationHolds(key)
	if err != nil || !held {
		return err == nil, err
	}
	return self.migrationReplaced(key)
}

// Whether the mirror holds the object under key, or its content in the record of the push that staged it, where the source
// evacuated it since.
func (self *EvsMirrorStore) migrationHolds(key EvsMirrorKey) (bool, error) {
	held, err := self.Has(key)
	if err != nil || held || key.Family != EvsMirrorSegments {
		return held, err
	}
	return self.migrationStaged(key.ObjectId)
}

// The first key whose copy differs. A fresh cross-log arrival, which is a merge's, must match in both directions. The
// destination admin files a new boundary for each copied ref, which replaces its old source reseed marker. extra gets each
// object that only the destination lists, where it is given, and says for a merge whether that is no difference (the file
// header's rows). unnamed says whether no version of the source names an object that the destination lacks, or none does any
// more; matched gets each object that both hold, as the destination listed it. staged says which segments the destination
// has to hold though the source lists none of them.
func storageMigrateCompare(ctx context.Context, source *EvsClient, destination *EvsClient, repoId Id, staged *storageStagedCheck, merge bool, extra func(object *protocol.EvsListedObject) (bool, error), unnamed func(key string) (bool, error), matched func(object *protocol.EvsListedObject) error) (string, error) {
	// the destination's list streams beside the source's: a goroutine walks it, handing each object over one at a time
	type listed struct {
		object *protocol.EvsListedObject
		err    error
	}
	compareCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	destinationObjects := make(chan listed)
	go func() {
		defer close(destinationObjects)
		err := storageMigrateListObjects(compareCtx, destination, repoId, func(object *protocol.EvsListedObject) error {
			if merge && strings.HasPrefix(object.GetKey(), "reseed/") {
				return nil
			}
			select {
			case destinationObjects <- listed{object: object}:
				return nil
			case <-compareCtx.Done():
				return compareCtx.Err()
			}
		})
		if err != nil {
			select {
			case destinationObjects <- listed{err: err}:
			case <-compareCtx.Done():
			}
		}
	}()
	var held *protocol.EvsListedObject
	ended := false
	next := func() error {
		item, ok := <-destinationObjects
		switch {
		case !ok:
			held, ended = nil, true
		case item.err != nil:
			return item.err
		default:
			held = item.object
			return staged.see(held)
		}
		return nil
	}
	if err := next(); err != nil {
		return "", err
	}
	mismatch := ""
	err := storageMigrateListObjects(ctx, source, repoId, func(object *protocol.EvsListedObject) error {
		if merge && strings.HasPrefix(object.GetKey(), "reseed/") {
			return nil
		}
		for !ended && held.GetKey() < object.GetKey() {
			// A whole continuation can already hold objects of its own.
			if extra != nil {
				if passed, err := extra(held); err != nil {
					return err
				} else if merge && !passed {
					mismatch = held.GetKey()
					return errStorageMigrateStop
				}
			}
			if err := next(); err != nil {
				return err
			}
		}
		if ended || held.GetKey() != object.GetKey() {
			if passed, err := unnamed(object.GetKey()); err != nil || passed {
				return err
			}
			mismatch = object.GetKey()
			return errStorageMigrateStop
		}
		if !bytes.Equal(held.GetSha256(), object.GetSha256()) {
			mismatch = object.GetKey()
			return errStorageMigrateStop
		}
		if err := matched(held); err != nil {
			return err
		}
		return next()
	})
	if err != nil && !errors.Is(err, errStorageMigrateStop) {
		return "", err
	}
	for mismatch == "" && !ended {
		if extra != nil {
			passed, err := extra(held)
			if err != nil {
				return "", err
			}
			if merge && !passed {
				return held.GetKey(), nil
			}
		}
		if err := next(); err != nil {
			return "", err
		}
	}
	if mismatch != "" {
		return mismatch, nil
	}
	return staged.missing(ctx, destination, repoId)
}

var errStorageMigrateStop = errors.New("storage: the walk stopped")

// Files a merge's ref boundaries after verification, then moves the destination's repo/ from arriving to active.
func (self *storageMigrationRun) activate(ctx context.Context, repo *SidecarMigrationRepo) error {
	migration := self.migration
	if self.mergeAccess != nil {
		if repo.SourceCutId == nil || *repo.SourceCutId == (Id{}) {
			return fmt.Errorf("%w: the source cut was not recorded", errStorageMigrateSourcePending)
		}
		if err := self.move(ctx, self.source, repo.RepoId, protocol.EvsRepoState_EVS_REPO_MOVING, protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED); err != nil {
			return storageMigrateSourceReleaseError(err)
		}
	}
	if err := self.prepareReadmit(ctx); err != nil {
		return err
	}
	destination := self.destination.Repo(repo.RepoId)
	if self.whole != nil {
		// the import the repo came into its store by goes along, before any device reads the repo here
		if err := carryEvsImported(ctx, self.source, destination, repo.arrivesUnder(self.migration.MigrationId)); err != nil {
			return err
		}
	}
	if self.mergeAccess == nil {
		return destination.callLifecycle(ctx, evsActivateCall(repo.RepoId))
	}
	if len(repo.ActivationDigest) == 0 {
		if err := self.keys.prepareActivationDeliveries(ctx, migration.MigrationId, repo.RepoId); err != nil {
			if errors.Is(err, ErrGkmReformRefused) {
				return self.migrateMismatch(ctx, repo, "gkm")
			}
			return err
		}
		filed, err := self.fileMoved(ctx, repo.RepoId)
		if err != nil {
			return err
		}
		filed.keep(repo)
		if err := self.save(); err != nil {
			return err
		}
	}
	err := destination.callMergeActivation(ctx, http.MethodPost, migration.MigrationId, repo.ActivationDigest)
	if !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE) &&
		!IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING) {
		return err
	}
	key, compareErr := self.compare(ctx, repo.RepoId)
	if compareErr != nil {
		return compareErr
	}
	if key != "" {
		return self.migrateMismatch(ctx, repo, key)
	}
	filed, err := self.fileMoved(ctx, repo.RepoId)
	if err != nil {
		return err
	}
	if !bytes.Equal(filed.activation[:], repo.ActivationDigest) {
		return self.migrateMismatch(ctx, repo, "activation")
	}
	err = destination.callMergeActivation(ctx, http.MethodPost, migration.MigrationId, repo.ActivationDigest)
	if IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING) {
		// the destination opens nothing before it reads in the network's log that the source was given over
		return errors.Join(errStorageMigrateActivationChanged, err)
	}
	return err
}

// Lists, once for a merge, the sidecars only its source admits.
func (self *storageMigrationRun) prepareReadmit(ctx context.Context) error {
	if self.mergeAccess == nil || self.migration.AdmissionsPrepared {
		return nil
	}
	readmit, err := self.mergeAccess.Readmit(ctx)
	if err != nil {
		return err
	}
	self.migration.Readmit = cloneStorageMigrateReadmit(readmit)
	self.migration.AdmissionsPrepared = true
	return self.save()
}

// Signs the stopped source's exact refs once their heads agree with the verified mirror, then binds their
// inventory and the selected destination GroupForm into the activation expectation. The destination checks the copy
// against it and holds it: from then on it opens as this and nothing else.
func (self *storageMigrationRun) fileMoved(ctx context.Context, repoId Id) (*storageMigrateFiled, error) {
	keys, ok := self.mergeAccess.Keys.(storageMigrateActivationKeys)
	if !ok {
		return nil, fmt.Errorf("%w: the merge provider has no GroupForm proof", ErrStorageMigrationIncomplete)
	}
	migration := self.migration
	if len(migration.Source.GenesisSha256) != sha256.Size {
		return nil, ErrStorageMigrationIncomplete
	}
	group, err := keys.MigrationGroupFormDigest(migration.MigrationId, repoId)
	if err != nil {
		return nil, err
	}
	mirror, err := self.mirror(repoId)
	if err != nil {
		return nil, err
	}
	refs, err := mirror.checkMigrationSourceRefs(ctx)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		// A verified record from before ordered inventories can rebuild them from the still-fenced source.
		// An older ordinary mirror may contain refs from another source incarnation.
		if _, err := mirror.syncMigration(ctx); err != nil {
			return nil, err
		}
		refs, err = mirror.checkMigrationSourceRefs(ctx)
	}
	if err != nil {
		return nil, err
	}
	destination := self.destination.Repo(repoId)
	auth, err := destination.movedFilingPin()
	if err != nil {
		return nil, err
	}
	args := &EvsMovedFileArgs{MigrationId: migration.MigrationId, SourceGenesisSha256: migration.Source.GenesisSha256}
	err = mirror.store.visitMigrationRefsErasureFirst(ctx, evsMigrationCopiedRefs, func(ref EvsMirrorRef) error {
		entry, err := destination.signMovedRef(args, auth, refs, &ref)
		if err != nil {
			return err
		}
		if err := destination.fileMoved(ctx, entry); err != nil {
			return fmt.Errorf("file boundary for ref %s: %w", ref.RefId, err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := self.fileImported(ctx, mirror, destination); err != nil {
		return nil, err
	}
	filed := &storageMigrateFiled{refsSha256: refs.Digest(), groupFormSha256: group}
	filed.activation = EvsMergeActivationDigest(repoId, migration.MigrationId, [sha256.Size]byte(migration.Source.GenesisSha256), filed.refsSha256, group)
	return filed, destination.holdMergeActivation(ctx, migration.MigrationId, filed.activation[:])
}

// What fileMoved filed of a repo's copy: its refs, the form that carries its keys, and the digest that binds both.
type storageMigrateFiled struct {
	refsSha256      [sha256.Size]byte
	groupFormSha256 [sha256.Size]byte
	activation      [sha256.Size]byte
}

// Writes it down on the repo's record.
func (self *storageMigrateFiled) keep(repo *SidecarMigrationRepo) {
	repo.BoundaryFiled = true
	repo.ActivationDigest, repo.RefsSha256, repo.GroupFormSha256 = self.activation[:], self.refsSha256[:], self.groupFormSha256[:]
}

// What the record holds of the repo's filed copy, false where its two digests aren't the ones that ActivationDigest binds.
func (self *SidecarMigrationRepo) brought(arrivalId Id, sourceGenesisSha256 []byte) (ConfigHostedMergeRepo, bool) {
	if len(self.RefsSha256) != sha256.Size || len(self.GroupFormSha256) != sha256.Size || len(sourceGenesisSha256) != sha256.Size {
		return ConfigHostedMergeRepo{}, false
	}
	brought := ConfigHostedMergeRepo{
		RepoId: self.RepoId, RefsSha256: [sha256.Size]byte(self.RefsSha256), GroupFormSha256: [sha256.Size]byte(self.GroupFormSha256),
	}
	digest := EvsMergeActivationDigest(self.RepoId, arrivalId, [sha256.Size]byte(sourceGenesisSha256), brought.RefsSha256, brought.GroupFormSha256)
	return brought, bytes.Equal(digest[:], self.ActivationDigest)
}

// An import's statement that its repo ends where the export did (evs_imported.go), filed before the repo is activated,
// so no device reads the repo without it. A repo of more refs than one statement covers comes in without one.
func (self *storageMigrationRun) fileImported(ctx context.Context, mirror *EvsMirror, destination *EvsRepo) error {
	migration := self.migration
	if migration.Reason != SidecarMigrationImport || migration.SourceExportMillis <= 0 {
		return nil
	}
	reader, err := mirror.store.store.Open(evsMigrationCopiedRefs)
	if err != nil {
		return err
	}
	defer reader.Close()
	maxByteCount := destination.client.settings.ImportedMaxByteCount - evsImportedStatementRoomByteCount
	refs, err := io.ReadAll(io.LimitReader(reader, maxByteCount+1))
	if err != nil {
		return err
	}
	if maxByteCount < int64(len(refs)) {
		destination.client.log.Warningf("[storage]repo %s has more refs than an import's statement covers: a device that read past the export keeps refusing it", destination.repoId)
		return nil
	}
	if err := destination.FileImported(ctx, &EvsImportedArgs{
		MigrationId: migration.MigrationId, SourceGenesisSha256: migration.Source.GenesisSha256,
		ExportTime: time.UnixMilli(migration.SourceExportMillis), Refs: refs,
	}); err != nil {
		return fmt.Errorf("file the import of repo %s: %w", destination.repoId, err)
	}
	return nil
}

// Compares the fresh source and verified mirror inventories in ID order before signing any witness.
func (self *EvsMirror) checkMigrationSourceRefs(ctx context.Context) (*EvsMovedRefs, error) {
	reader, err := self.store.store.Open(evsMigrationCopiedRefs)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	refs := NewEvsMovedRefs(self.repoId)
	matched := 0
	err = self.visitMigrationRefs(ctx, func(ref EvsMirrorRef) error {
		copied, ok, err := readEvsMigrationRef(reader)
		if err != nil {
			return err
		}
		if !ok || copied != ref {
			return fmt.Errorf("%w: ref %s differs from the verified source inventory", ErrStorageMigrateCopy, ref.RefId)
		}
		held, ok, err := self.store.Ref(ref.RefId)
		if err != nil {
			return err
		}
		if !ok || held.Version != ref.Version || held.Chain != ref.Chain {
			return fmt.Errorf("%w: ref %s differs from the verified source mirror", ErrStorageMigrateCopy, ref.RefId)
		}
		refs.Add(ref.RefId, ref.Version, ref.Chain)
		matched++
		return nil
	})
	if err != nil {
		return nil, err
	}
	if _, more, err := readEvsMigrationRef(reader); err != nil {
		return nil, err
	} else if more {
		return nil, fmt.Errorf("%w: the mirror holds refs the source did not serve", ErrStorageMigrateCopy)
	}
	localCount, err := self.countMigrationRefs(ctx)
	if err != nil {
		return nil, err
	}
	if matched != localCount {
		return nil, fmt.Errorf("%w: source accounted for %d of %d mirrored refs", ErrStorageMigrateCopy, matched, localCount)
	}
	return refs, nil
}

// The source's repo/ to moved naming the destination's mode, which frees its objects.
func (self *storageMigrationRun) free(ctx context.Context, repo *SidecarMigrationRepo) error {
	if err := self.barrier(ctx, StorageMigrateBarrierFree, repo.RepoId); err != nil {
		return err
	}
	switch {
	case self.mergeAccess == nil:
	case self.routeOf(repo) == storageMigrateRouteMerge:
		if err := self.checkMerged(ctx, repo); err != nil {
			return errors.Join(errStorageMigrateSourcePending, err)
		}
	default:
		if err := self.destination.Repo(repo.RepoId).checkMergeActivation(ctx, self.migration.MigrationId, repo.ActivationDigest); err != nil {
			return err
		}
	}
	err := self.move(ctx, self.source, repo.RepoId, protocol.EvsRepoState_EVS_REPO_MOVED, storageMigrateStoreMode(self.migration.Destination.Mode))
	if err != nil && self.mergeAccess != nil && ctx.Err() == nil {
		return storageMigrateSourceReleaseError(err)
	}
	return err
}

// Whether the destination, on a log of its own, still answers with what repo merged into there: its log names that repo,
// standing and of repo's kind, and every ref of it reads fresh as a history that holds this device's own pushes and
// the heads it pinned as it merged, which a store put back to an earlier state does not.
func (self *storageMigrationRun) checkMerged(ctx context.Context, repo *SidecarMigrationRepo) error {
	targetId := storageMigrateMergeTarget(repo, self.migration.clashOfRepo(repo.RepoId))
	if targetId == repo.RepoId || self.mergeAccess.Repos == nil {
		return fmt.Errorf("%w: a merge into no other repo of the destination's log", ErrStorageMigrationIncomplete)
	}
	// refreshes the destination's log
	if _, err := self.mergeAccess.Repos(ctx); err != nil {
		return err
	}
	row, err := storageMigrateRepoRow(*self.migration.Destination, self.destination, &SidecarMigrationRepo{RepoId: targetId})
	if err != nil {
		return err
	}
	if row == nil || !aclRepoRowStands(row) || row.GetKind() != repo.Kind {
		return fmt.Errorf("%w: the destination's log no longer names the repo %s merged into", ErrStorageMigrateMismatch, repo.RepoId)
	}
	target := self.destination.Repo(targetId)
	listing, err := target.ListRefs(ctx, nil)
	if err != nil {
		return err
	}
	for _, ref := range listing.Refs {
		refId, err := IdFromBytes(ref.GetRefId())
		if err != nil {
			return ErrEvsReplyInvalid
		}
		if _, err := target.readHeadSummary(ctx, refId, true); err != nil {
			return err
		}
	}
	return nil
}

// Keeps a changed or temporarily unreachable cut pending. Other refusals keep their original status.
func storageMigrateSourceReleaseError(err error) error {
	if StoreUnanswered(err) || IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED) {
		return errors.Join(errStorageMigrateSourcePending, err)
	}
	return err
}

// A missing source acknowledgement leaves its release pending. The verified destination can still deliver keys.
func (self *storageMigrationRun) finishMergeSource(ctx context.Context, repo *SidecarMigrationRepo) (SidecarMigrationStep, error) {
	if self.mergeAccess == nil || self.keys == nil {
		return repo.Step, ErrStorageMigrationIncomplete
	}
	pending := errStorageMigrateSourcePending
	if self.source != nil {
		err := self.free(ctx, repo)
		if err == nil {
			if err := self.barrier(ctx, StorageMigrateBarrierSourceReleased, repo.RepoId); err != nil {
				return repo.Step, err
			}
			return SidecarMigrationStepDelivering, nil
		}
		if !errors.Is(err, errStorageMigrateSourcePending) {
			return repo.Step, err
		}
		pending = err
	}
	_, err := self.deliverMergeKeys(ctx, repo)
	switch {
	case err == nil, errors.Is(err, ErrStorageMigrateKeysWaits):
		return repo.Step, pending
	case StoreUnanswered(err):
		return repo.Step, errors.Join(pending, err)
	default:
		return repo.Step, err
	}
}

// Delivers under the active destination receipt, independently of whether the source can answer now.
func (self *storageMigrationRun) deliverMergeKeys(ctx context.Context, repo *SidecarMigrationRepo) (*StorageMigrateKeysResult, error) {
	if self.keys == nil {
		return nil, fmt.Errorf("%w: the merged repo's key provider", ErrStorageMigrationIncomplete)
	}
	if err := self.destination.Repo(repo.RepoId).checkMergeActivation(ctx, self.migration.MigrationId, repo.ActivationDigest); err != nil {
		return nil, err
	}
	return self.keys.Deliver(ctx, self.migration.MigrationId, repo.RepoId)
}

// The wire's mode of a store.
func storageMigrateStoreMode(mode StorageMode) protocol.EvsStoreMode {
	switch mode {
	case StorageModeHosted:
		return protocol.EvsStoreMode_EVS_STORE_HOSTED
	case StorageModeNetwork:
		return protocol.EvsStoreMode_EVS_STORE_NETWORK
	case StorageModeIsland:
		return protocol.EvsStoreMode_EVS_STORE_ISLAND
	}
	return protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED
}
