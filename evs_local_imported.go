//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// A mount of a repo that an import of an older export brought back (§11.13.1's older row; evs_imported.go). The mount
// applied versions of the old store that the store in use does not have, so its records of the ref start again:
//
//	keep     the tip the ref had goes to refs/ur/kept/<migration_id>/<ref_id>, which git gc keeps with every commit it
//	         reaches, and becomes a git push that ur storage left lists and writes out as a bundle
//	         (evs_imported_aside.go), delivered nowhere
//	restart  the ref's record goes back to version 0, its tips log, tip index, held paths and born journal emptied, and
//	         the replay that found it goes on from there: settle then moves the local branch back where it stood at the
//	         tip applied last, as for a FORCE, and leaves a clone's own commits to the person's next push
//	once     the record names the newest import, so a later replay goes on from what this one applied. A mount that
//	         replayed nothing while several came is held to each it does not name, oldest first, and keeps its tip
//	         under the first that took a version it applied

package sidecar

import (
	"context"
	"encoding/hex"
	"slices"
)

// The ref prefix at which a mount keeps the tips an import took.
const evsLocalKeptRefPrefix = evsLocalDaemonRefPrefix + "/kept/"

// The ref that keeps the tip of refId an import took: one for each migration.
func evsLocalKeptRef(migrationId Id, refId Id) string {
	return evsLocalKeptRefPrefix + evsUrlId(migrationId) + "/" + evsUrlId(refId)
}

// The ref's record, started again where an import took versions it stands on: see the file header.
func (self *EvsGitSyncEngine) restartPastImport(ctx context.Context, ref *EvsGitRef) (*EvsGitRef, error) {
	losses, err := self.client.pins.importLosses(self.mount.RepoId, ref.RefId, ref.ImportId)
	if err != nil || len(losses) == 0 {
		return ref, err
	}
	release, err := self.mount.locks.LockApply(ctx, ref.RefId)
	if err != nil {
		return nil, err
	}
	defer release()
	stored, err := self.state.gitRef(ref.RefId)
	if err != nil {
		return nil, err
	}
	newestId := losses[len(losses)-1].taken.MigrationId
	at := slices.IndexFunc(losses, func(lost *evsImportLost) bool { return lost.loss.Version < stored.Version })
	if at < 0 {
		stored.ImportId = &newestId
		return stored, self.state.writeGitRef(stored)
	}
	if stored.Tip != nil {
		if err := self.mount.updateRefs(ctx, []string{"update " + evsLocalKeptRef(losses[at].taken.MigrationId, ref.RefId) + " " + stored.Tip.String()}); err != nil {
			return nil, err
		}
		if err := self.client.writeQueue().keepGitAside(self.mount.RepoId, stored, losses[at]); err != nil {
			return nil, err
		}
	}
	if err := self.state.emptyRef(stored); err != nil {
		return nil, err
	}
	restarted := newEvsGitRef(self.mount.RepoId, ref.RefId)
	restarted.AppliedTip, restarted.SettleStopped, restarted.AppliedOrder = stored.AppliedTip, stored.SettleStopped, stored.AppliedOrder
	restarted.ImportId = &newestId
	if err := self.state.writeGitRef(restarted); err != nil {
		return nil, err
	}
	self.client.writeQueue().changed()
	return restarted, nil
}

// Empties what the state holds of the ref beside its record.
func (self *evsLocalState) emptyRef(ref *EvsGitRef) error {
	for page := uint64(0); page <= evsGitTipPage(ref.Version); page += 1 {
		entries, err := self.tipPage(ref.RefId, page)
		if err != nil {
			return err
		}
		if len(entries) == 0 {
			continue
		}
		if err := self.writeJson(EvsLocalKey{Family: EvsLocalTips, RefId: ref.RefId, Page: page}, []*evsGitTipEntry{}); err != nil {
			return err
		}
	}
	refIdText := hex.EncodeToString(ref.RefId[:])
	for oidByte := range 256 {
		key := EvsLocalKey{Family: EvsLocalTipIndex, OidByte: byte(oidByte)}
		rows := []*evsGitTipIndexRow{}
		if _, err := self.readJson(key, &rows); err != nil {
			return err
		}
		left := slices.DeleteFunc(slices.Clone(rows), func(row *evsGitTipIndexRow) bool { return row.RefId == refIdText })
		if len(left) == len(rows) {
			continue
		}
		if err := self.writeJson(key, left); err != nil {
			return err
		}
	}
	if err := self.writeHeld(ref.RefId, evsGitHeldSet{}); err != nil {
		return err
	}
	return self.writeBorn(ref.RefId, map[string]uint64{})
}

// Keeps the tip a mount's ref had as a git push set aside, once an import (evs_local_imported.go), and counts it with
// what the import kept, once too: a stop between the two leaves the count to the next replay.
func (self *evsQueue) keepGitAside(repoId Id, ref *EvsGitRef, lost *evsImportLost) error {
	taken, loss := lost.taken, lost.loss
	err := func() error {
		self.lock.Lock()
		defer self.lock.Unlock()
		if err := self.loadWithLock(); err != nil {
			return err
		}
		store, err := self.store()
		if err != nil {
			return err
		}
		records, err := self.waitingWithLock(store, func(record *evsQueueRecord) bool {
			return record.RepoId == repoId && record.Kept != nil && record.Kept.MigrationId == taken.MigrationId && record.Git != nil && record.Git.RefId == ref.RefId
		})
		if err != nil || 0 < len(records) {
			return err
		}
		if err := self.keyWithLock(store); err != nil {
			return err
		}
		seq, queueId := self.nextWithLock()
		record := &evsQueueRecord{
			Version: evsQueueRecordVersion, QueueId: queueId, Seq: seq, Kind: EvsQueueKindGit, RepoId: repoId, RefName: ref.Name,
			Git: &evsQueueGit{RefId: ref.RefId, New: ref.Tip.String()}, MadeMs: self.client.clock.Now().UnixMilli(), Filling: true, State: EvsQueueWaiting,
			Source: &evsCacheStoreRef{}, Kept: &evsQueueAside{MigrationId: taken.MigrationId, CommitVersion: ref.Version},
		}
		copy(record.Source.GenesisSha256[:], taken.SourceGenesisSha256)
		if named := self.client.args.QueueRepoName; named != nil {
			record.RepoName = named(repoId)
		}
		_, err = self.stageWithLock(store, record, nil, nil)
		return err
	}()
	if err != nil || loss.TipKept {
		return err
	}
	loss.TipKept = true
	taken.KeptCount += 1
	return self.client.pins.keepImport(repoId, taken)
}
