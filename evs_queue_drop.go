//go:build !ios_extension

// What a person's deletion of a file's old versions takes from this device's own write queue (§11.7's drop, §11.11's queue
// row; evs_drop_push.go; owner decisions 1359 and 1469). A file that is deleted already has nothing left once its old versions
// are deleted for good, so what this device still holds of it goes too: its kept versions (evs_queue.go's kept row) and its
// writes that wait, both from before the deletion.
//
//	who      the device the person deleted on, alone. Another device's waiting writes and kept versions stay, and a synced
//	         cache's copies are its mirror's (evs_drop_apply.go)
//	what     the dry run names each change by queue_id and content and counts them (EvsDropPreview.UnsentCount), so the number
//	         that the person agrees to is the list that goes. At the yes those of the list go that are still here as they
//	         were named, and nothing is ever added: a change made since the dry run stays, a write that joined a named one
//	         too. A path whose file stands when the drop is made or carried out keeps everything
//	when     the drop is carried out: its window passed by this device's clock and evs reports it done, or lists it no more
//	         DropUnlistedAge after the window by evs's clock, since one cancelled or refused stays listed for good
//	         (EvsMirrorDrop.reported). A cancelled or refused drop takes nothing. A change on its way to the store, or being
//	         decided on by the person, is taken at a later look, if it is still here
//	note     queue/e/<preview_id>, kept until then across restarts: written before the DROP is sent, since an answer can be
//	         lost, and completed with the drop's id once it committed. A second try of the same dry run finds the first
//	         try's note and leaves it as it is, and the dry run taken up again counts what that note names. A note without
//	         an id takes it from the DROP itself, as this device signed it, and goes where none shows within
//	         evsQueueDropCommitBound
//	look     beside each delivery round (runEvsQueueDelivery, DeliverQueue): at the window's end, then every
//	         evsQueueDropInterval until evs is done
//
// On every leg but ios_extension. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"
)

// The code of a waiting write that a deletion for good took.
const EvsQueueCodeDropped = "EVS_QUEUE_DROPPED"

const (
	// How often a drop past its window is asked about: evs ends one a day or more after it was made.
	evsQueueDropInterval = time.Hour
	// How long a drop whose answer was lost may take to show: past any statement's own time bounds.
	evsQueueDropCommitBound = 24 * time.Hour
)

// One DROP push of this device that this device's queue waits for.
type evsQueueDropNote struct {
	RepoId    Id     `json:"repo_id"`
	RefName   []byte `json:"ref_name"`
	PreviewId []byte `json:"preview_id"`
	MadeMs    int64  `json:"made_ms"`
	// when its window ends, and once it is known to have committed, its id and ref version
	NotBeforeMs int64  `json:"not_before_ms"`
	DropId      *Id    `json:"drop_id,omitempty"`
	Version     uint64 `json:"version,omitempty"`
	// what it takes
	Changes []*evsQueueDropChange `json:"changes"`
}

// A change of a deleted file, as it stood at the dry run that the person agreed to.
type evsQueueDropChange struct {
	QueueId Id     `json:"queue_id"`
	Seq     uint64 `json:"seq"`
	Path    string `json:"path"`
	// nil for a removal
	Sha256 []byte `json:"sha256,omitempty"`
}

// Whether record is the change as it was named: a write that joined it since is newer than what the person agreed to.
func (self *evsQueueDropChange) names(record *evsQueueRecord) bool {
	return record.QueueId == self.QueueId && len(record.Writes) == 1 && record.Writes[0].Path == self.Path &&
		bytes.Equal(evsQueueContentSha256(record.Writes[0]), self.Sha256)
}

// A write's content hash, nil for a removal.
func evsQueueContentSha256(write *evsQueueWrite) []byte {
	if write.Content == nil {
		return nil
	}
	return write.Content.Sha256
}

// The name of the queue's record of one deletion of old versions.
func evsQueueDropName(previewId []byte) string {
	return evsQueueDropPrefix + hex.EncodeToString(previewId)
}

// The paths among lineages whose file is deleted.
func evsDropDeletedPaths(lineages []*EvsDropLineage) map[string]bool {
	deleted := map[string]bool{}
	for _, lineage := range lineages {
		if lineage.DropPath.GetBoundary() == EvsDropBoundaryRemoved {
			deleted[lineage.Path] = true
		}
	}
	return deleted
}

// What a drop of batch takes from this device, for its dry run to count and to hold: nothing is added to it later. A dry run
// that is taken up again after its drop was sent has what the first try noted.
func (self *evsQueue) changesOfBatch(repo *EvsRepo, refName []byte, batch *EvsDropPreviewBatch) ([]*evsQueueDropChange, error) {
	note, err := self.noteOf(repo, refName, batch)
	if err != nil {
		return nil, err
	}
	if note != nil {
		return self.stillNamed(note.Changes)
	}
	return self.changesOfDeleted(repo, refName, batch.Lineages)
}

// This device's kept versions and waiting writes of the files among lineages that are deleted, in the order made.
func (self *evsQueue) changesOfDeleted(repo *EvsRepo, refName []byte, lineages []*EvsDropLineage) ([]*evsQueueDropChange, error) {
	deleted := evsDropDeletedPaths(lineages)
	if len(deleted) == 0 {
		return nil, nil
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return nil, err
	}
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	names := []string{}
	for queueId := range self.unsettled {
		names = append(names, evsQueueEndedName(queueId))
	}
	waiting, err := store.List(evsQueueWaitingPrefix)
	if err != nil {
		return nil, err
	}
	for _, entry := range waiting {
		names = append(names, entry.Name)
	}
	changes := []*evsQueueDropChange{}
	for _, name := range names {
		record, err := self.readRecord(store, name)
		if err != nil {
			return nil, err
		}
		if record.RepoId != repo.repoId || !bytes.Equal(evsQueueRefName(record.RefName), evsQueueRefName(refName)) ||
			!evsQueueKeepsFile(repo, record) || !deleted[record.Writes[0].Path] {
			continue
		}
		write := record.Writes[0]
		changes = append(changes, &evsQueueDropChange{QueueId: record.QueueId, Seq: record.Seq, Path: write.Path, Sha256: evsQueueContentSha256(write)})
	}
	slices.SortFunc(changes, func(a *evsQueueDropChange, b *evsQueueDropChange) int { return cmp.Compare(a.Seq, b.Seq) })
	return changes, nil
}

// The record of a named change where this device still has it as it was named, waiting or kept. Nil where it landed, the
// person decided on it, or a newer write joined it. The caller holds the queue's lock and has loaded the queue.
func (self *evsQueue) namedWithLock(store SidecarStore, change *evsQueueDropChange) (*evsQueueRecord, error) {
	record, err := self.recordWithLock(store, change.QueueId, change.Seq)
	if err != nil || record == nil || !change.names(record) {
		return nil, err
	}
	if _, kept := self.unsettled[record.QueueId]; record.State != EvsQueueWaiting && !kept {
		return nil, nil
	}
	return record, nil
}

// Those of changes that this device still has as they were named.
func (self *evsQueue) stillNamed(changes []*evsQueueDropChange) ([]*evsQueueDropChange, error) {
	if len(changes) == 0 {
		return nil, nil
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return nil, err
	}
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	still := []*evsQueueDropChange{}
	for _, change := range changes {
		record, err := self.namedWithLock(store, change)
		if err != nil {
			return nil, err
		}
		if record != nil {
			still = append(still, change)
		}
	}
	return still, nil
}

// The note that an earlier try of batch's drop left, nil for none. The dry run's id is evs's word, so one that stands for
// another drop here is refused.
func (self *evsQueue) noteOf(repo *EvsRepo, refName []byte, batch *EvsDropPreviewBatch) (*evsQueueDropNote, error) {
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	note, err := evsCacheReadJson[evsQueueDropNote](store, evsQueueDropName(batch.PreviewId))
	if err != nil || note == nil {
		return nil, err
	}
	deleted := evsDropDeletedPaths(batch.Lineages)
	if note.RepoId != repo.repoId || !bytes.Equal(note.RefName, evsQueueRefName(refName)) ||
		slices.ContainsFunc(note.Changes, func(change *evsQueueDropChange) bool { return !deleted[change.Path] }) {
		return nil, fmt.Errorf("%w: a dry run under the id of another drop of this device", ErrEvsReplyInvalid)
	}
	return note, nil
}

// Notes what a DROP push of batch is to take here, before it is sent: what the dry run named and is still here as it was
// named. The note of an earlier try stays as it is. Nil where there is nothing to take.
func (self *evsQueue) noteDrop(repo *EvsRepo, refName []byte, batch *EvsDropPreviewBatch, now bool) (*evsQueueDropNote, error) {
	if note, err := self.noteOf(repo, refName, batch); err != nil || note != nil {
		return note, err
	}
	changes, err := self.stillNamed(batch.unsent)
	if err != nil || len(changes) == 0 {
		return nil, err
	}
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	madeMs := self.client.clock.Now().UnixMilli()
	note := &evsQueueDropNote{
		RepoId: repo.repoId, RefName: bytes.Clone(evsQueueRefName(refName)), PreviewId: bytes.Clone(batch.PreviewId),
		MadeMs: madeMs, NotBeforeMs: madeMs, Changes: changes,
	}
	if !now {
		note.NotBeforeMs += DefaultEvsFormatSettings().DropWindowMs()
	}
	if err := evsCacheWriteJson(store, evsQueueDropName(note.PreviewId), note); err != nil {
		return nil, err
	}
	self.dropLookMs.Store(0)
	return note, nil
}

// Completes note, nil for none, with the push that committed. Where that can't be kept, a look finds the DROP by its dry run.
func (self *evsQueue) noteDropCommitted(note *evsQueueDropNote, pushed *EvsDropPushResult) {
	if note == nil {
		return
	}
	committed := *note
	committed.DropId, committed.Version, committed.NotBeforeMs = &pushed.DropId, pushed.Version, pushed.NotBefore.UnixMilli()
	store, err := self.store()
	if err == nil {
		err = evsCacheWriteJson(store, evsQueueDropName(note.PreviewId), &committed)
	}
	if err != nil {
		self.client.log.Warningf("[evs]the write queue's note of drop %s: %v", pushed.DropId, err)
	}
	self.dropLookMs.Store(0)
	self.wakeDelivery()
}

// Looks at each drop this device's queue waits for, and takes what the ones carried out name. Answers when to look again, zero
// where none waits. One that fails leaves the others looked at.
func (self *evsQueue) applyDrops(ctx context.Context) (time.Time, error) {
	self.deliverLock.Lock()
	defer self.deliverLock.Unlock()
	store, err := self.store()
	if err != nil {
		return time.Time{}, err
	}
	entries, err := store.List(evsQueueDropPrefix)
	if err != nil || len(entries) == 0 {
		return time.Time{}, err
	}
	now := self.client.clock.Now()
	if look := evsTime(self.dropLookMs.Load()); now.Before(look) {
		return look, nil
	}
	next := now.Add(evsQueueDropInterval)
	waits := false
	var failed error
	for _, entry := range entries {
		note, err := evsCacheReadJson[evsQueueDropNote](store, entry.Name)
		if err == nil && note == nil {
			continue
		}
		var look time.Time
		if err == nil {
			look, err = self.applyDrop(ctx, store, entry.Name, note)
		}
		if ctx.Err() != nil {
			return time.Time{}, ctx.Err()
		}
		if err != nil {
			if failed == nil {
				failed = err
			}
			look = now.Add(evsQueueDropInterval)
		}
		if look.IsZero() {
			continue
		}
		if !waits || look.Before(next) {
			next = look
		}
		waits = true
	}
	if !waits {
		return time.Time{}, failed
	}
	self.dropLookMs.Store(next.UnixMilli())
	return next, failed
}

// Looks at one drop: see the file header's when row. Answers when to look again, zero once its note is gone.
func (self *evsQueue) applyDrop(ctx context.Context, store SidecarStore, name string, note *evsQueueDropNote) (time.Time, error) {
	now := self.client.clock.Now()
	if notBefore := evsTime(note.NotBeforeMs); now.Before(notBefore) {
		return notBefore, nil
	}
	state, err := self.client.verifier.config()
	if err != nil {
		return time.Time{}, err
	}
	if state.Repo(note.RepoId) == nil {
		// nobody here can learn how it ended: what is kept stays for the person to decide on
		return time.Time{}, store.Remove(name)
	}
	repo := self.client.Repo(note.RepoId)
	table, err := repo.dropTable(ctx)
	if err != nil {
		return time.Time{}, err
	}
	refId, err := repo.resolveRefId(ctx, note.RefName, nil)
	if err != nil {
		return time.Time{}, err
	}
	if note.DropId == nil {
		found, err := self.findDrop(ctx, repo, refId, note, table)
		if err != nil {
			return time.Time{}, err
		}
		if !found {
			if evsTime(note.MadeMs).Add(evsQueueDropCommitBound).Before(now) {
				return time.Time{}, store.Remove(name)
			}
			return now.Add(evsQueueDropInterval), nil
		}
		if err := evsCacheWriteJson(store, name, note); err != nil {
			return time.Time{}, err
		}
		if notBefore := evsTime(note.NotBeforeMs); now.Before(notBefore) {
			return notBefore, nil
		}
	}
	drop := &EvsMirrorDrop{RefId: refId, Version: note.Version, DropId: *note.DropId, NotBeforeMs: note.NotBeforeMs}
	switch drop.reported(table, DefaultEvsMirrorSettings().DropUnlistedAge) {
	case evsDropReportVoid:
		return time.Time{}, store.Remove(name)
	case evsDropReportWaits:
		return now.Add(evsQueueDropInterval), nil
	}
	left := []*evsQueueDropChange{}
	for _, change := range note.Changes {
		theirs, err := self.client.unsettledTheirs(ctx, &evsQueueRecord{
			RepoId: note.RepoId, RefName: note.RefName, Writes: []*evsQueueWrite{{Path: change.Path}},
		})
		if err != nil {
			return time.Time{}, err
		}
		if !theirs.Removed {
			// somebody made the file again
			continue
		}
		taken, err := self.takeDropped(change)
		if err != nil {
			return time.Time{}, err
		}
		if !taken {
			left = append(left, change)
		}
	}
	if len(left) == 0 {
		return time.Time{}, store.Remove(name)
	}
	note.Changes = left
	return now.Add(evsQueueDropInterval), evsCacheWriteJson(store, name, note)
}

// Finds the committed DROP of a note whose answer was lost, by its dry run, and completes the note from the DROP's own
// statement and body, which must be this device's.
func (self *evsQueue) findDrop(ctx context.Context, repo *EvsRepo, refId Id, note *evsQueueDropNote, table *evsDropTable) (bool, error) {
	identity := self.client.args.Identity()
	if identity == nil {
		return false, ErrEvsNoConfig
	}
	for _, status := range table.statuses {
		if !bytes.Equal(status.GetPreviewId(), note.PreviewId) || !bytes.Equal(status.GetRefId(), refId.Bytes()) {
			continue
		}
		head, err := repo.readHeadAlone(ctx, refId, true)
		if err != nil {
			return false, err
		}
		statement, err := repo.dropStatement(ctx, head, status)
		if err != nil {
			return false, err
		}
		history, err := repo.dropBody(ctx, head, status)
		if err != nil {
			return false, err
		}
		if !bytes.Equal(statement.Statement.Push.GetSignerSidecarId(), identity.SidecarId.Bytes()) || !bytes.Equal(history.GetPreviewId(), note.PreviewId) {
			return false, fmt.Errorf("%w: a drop that evs lists under this device's dry run and this device didn't sign", ErrEvsReplyInvalid)
		}
		dropId, err := IdFromBytes(history.GetDropId())
		if err != nil {
			return false, fmt.Errorf("%w: a drop's id", ErrEvsReplyInvalid)
		}
		note.DropId, note.Version, note.NotBeforeMs = &dropId, status.GetVersion(), history.GetNotBeforeMs()
		return true, nil
	}
	return false, nil
}

// Takes one named change from this device, its content with it. False where it is on its way to the store or the person is
// deciding on a kept one, so a later look takes it. The caller holds deliverLock, so no round is delivering it.
func (self *evsQueue) takeDropped(change *evsQueueDropChange) (bool, error) {
	if !self.settleLock.TryLock() {
		return false, nil
	}
	defer self.settleLock.Unlock()
	busy := false
	record, err := func() (*evsQueueRecord, error) {
		self.lock.Lock()
		defer self.lock.Unlock()
		if err := self.loadWithLock(); err != nil {
			return nil, err
		}
		store, err := self.store()
		if err != nil {
			return nil, err
		}
		record, err := self.namedWithLock(store, change)
		if err != nil || record == nil || record.State != EvsQueueWaiting {
			return record, err
		}
		if self.foreground[record.QueueId] || record.Filling || len(record.Joining) != 0 || len(record.Attempts) != 0 {
			busy = true
			return nil, nil
		}
		// no write joins it from here on (pick)
		self.picked, self.pickedDone = &record.QueueId, make(chan struct{})
		return record, nil
	}()
	switch {
	case err != nil || busy:
		return false, err
	case record == nil:
		// it landed, the person decided on it, or a newer write joined it
		return true, nil
	case record.State != EvsQueueWaiting:
		// alone: one that it was based on goes only where it is named itself
		if err := self.settle(record.QueueId, true); err != nil && !errors.Is(err, ErrEvsUnsettledGone) {
			return false, err
		}
		return true, nil
	}
	defer self.release()
	record.State, record.Code, record.Settled = EvsQueueRefused, EvsQueueCodeDropped, true
	return true, self.end(record)
}
