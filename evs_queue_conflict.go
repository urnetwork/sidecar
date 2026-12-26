//go:build !ios_extension

// The files changed here while the store's holder was away that changed there too (evs_queue.go; §11.11's queue row,
// D-SDK-37): both versions stand, and the person chooses. Until then this device holds the only copy of what was written
// here, so the queue keeps it past its delivery.
//
//	kept      a queued write of one path, in a repo where people keep files (evsQueueKeepsConflict), that delivery ended
//	          in a conflict: its record and its content stay in the evs component's store, sealed as the queue's are,
//	          outside the cache's cap and QueueOutcomeKeep. A conflict that a caller was still waiting for is that caller's,
//	          who has the content: nothing is kept of it
//	listed    UnsettledChanges: one row per file change, its version here and the newest version in the store. A change based
//	          on an earlier kept one stands for both, since whoever wrote it had the earlier one before them. Both removed the
//	          path: nothing is left to choose, and the row goes by itself
//	read      ReadUnsettledChange: either version's content
//	settled   SettleChange: mine writes this device's version over the version the person was shown, never over a later one
//	          (ErrEvsUnsettledMoved); both writes it beside, under a name of its own; theirs writes nothing. Each then drops
//	          what was kept here. The write is a queue write like any other: with the holder away again it waits, and it may
//	          end in a conflict again, kept again
//
// Safe for concurrent use: one choice at a time.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// No kept change has this queue_id: it was chosen on already, here or in another window.
	ErrEvsUnsettledGone = errors.New("evs: no choice waits for that change")
	// The path moved past the version the choice was made on.
	ErrEvsUnsettledMoved = errors.New("evs: the file changed again since the two versions were shown")
	// A later change of the path still waits for the holder.
	ErrEvsUnsettledWaits = errors.New("evs: a newer change of the file still waits to be sent")
	// The change here removed the file, so it has no content to keep or show.
	ErrEvsUnsettledRemoved = errors.New("evs: that version removed the file")
	// A choice SettleChange does not take.
	ErrEvsUnsettledChoice = errors.New("evs: the choice is mine, theirs or both")
)

// The two versions of a file changed on both sides, and the choice that keeps both.
const (
	EvsConflictMine   = "mine"
	EvsConflictTheirs = "theirs"
	EvsConflictBoth   = "both"
)

const (
	// The most one look at the store's version takes, so an unreachable holder holds up no list.
	evsUnsettledReadTimeout = 20 * time.Second
	// The names a copy tries beside the file.
	evsUnsettledCopyCount = 20
)

// A file changed here and in the store, and not chosen on yet.
type EvsUnsettledChange struct {
	QueueId Id
	RepoId  Id
	// nil for main
	RefName []byte
	// Never logged (I-13).
	Path string

	// The version here: when it was made, its size, whether it removed the file, and the agent it was made for, nil for the
	// person's own.
	Made    time.Time
	Size    int64
	Removed bool
	AgentId *Id

	// The newest version in the store, nil where it couldn't be read now, for TheirsErr.
	Theirs    *EvsUnsettledTheirs
	TheirsErr error
}

// The store's side of an unsettled change.
type EvsUnsettledTheirs struct {
	// What a choice names, the path's newest version, a removal's too; 0 where the store shows nothing of the path.
	Version         uint64
	Removed         bool
	Time            time.Time
	SignerSidecarId Id
	// The path keeps no old versions, so what is written over this one replaces it for good.
	Versionless bool
}

// What a choice did.
type EvsSettledChange struct {
	// The path written, the file's own or its copy's; "" where nothing was.
	Path string
	// The write waits for the holder; nil where it landed.
	Queued *EvsQueued
}

// Whether a file change that ends in a conflict keeps its content for the person: one path's write in a repo where people
// keep files, outside the paths only sidecar's own writers use. A record whose repo the state doesn't show is kept, since
// dropping it can't be taken back.
func evsQueueKeepsConflict(repo *EvsRepo, record *evsQueueRecord) bool {
	if record.Kind != EvsQueueKindFile || len(record.Writes) != 1 || len(record.Joining) != 0 || len(record.Released) != 0 {
		return false
	}
	if evsVersioningRuleExempt(record.RefName, record.Writes[0].Path) {
		return false
	}
	kind, err := repo.repoKind()
	return err != nil || kind == protocol.RepoKind_REPO_KIND_GENERAL
}

// Counts the changes the person has to choose on: a kept change that a later kept one was based on is that one's.
func (self *evsQueue) countUnsettledWithLock() {
	based := map[Id]bool{}
	for _, after := range self.unsettled {
		if after != nil {
			based[*after] = true
		}
	}
	count := int64(0)
	for queueId := range self.unsettled {
		if !based[queueId] {
			count += 1
		}
	}
	self.unsettledCount.Store(count)
}

// The records the person has to choose on, in the order made.
func (self *evsQueue) unsettledRecords() ([]*evsQueueRecord, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return nil, err
	}
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	based := map[Id]bool{}
	for _, after := range self.unsettled {
		if after != nil {
			based[*after] = true
		}
	}
	records := []*evsQueueRecord{}
	for queueId := range self.unsettled {
		if based[queueId] {
			continue
		}
		record, err := self.readRecord(store, evsQueueEndedName(queueId))
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	slices.SortFunc(records, func(a *evsQueueRecord, b *evsQueueRecord) int {
		return cmp.Compare(a.Seq, b.Seq)
	})
	return records, nil
}

// The kept record of queueId, ErrEvsUnsettledGone where the person has none to choose on.
func (self *evsQueue) unsettledRecord(queueId Id) (*evsQueueRecord, error) {
	records, err := self.unsettledRecords()
	if err != nil {
		return nil, err
	}
	for _, record := range records {
		if record.QueueId == queueId {
			return record, nil
		}
	}
	return nil, ErrEvsUnsettledGone
}

// Drops a settled record's content; its outcome stays as any other's does.
func (self *evsQueue) dropSettledWithLock(store SidecarStore, record *evsQueueRecord) error {
	record.Kept = false
	if err := self.dropContent(record); err != nil {
		return err
	}
	return self.writeRecord(store, record)
}

// Ends the choice on queueId and on the kept changes it was based on, what they kept here dropped.
func (self *evsQueue) settle(queueId Id) error {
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
		chain := []*evsQueueRecord{}
		for at := &queueId; at != nil; {
			after, kept := self.unsettled[*at]
			if !kept {
				break
			}
			record, err := self.readRecord(store, evsQueueEndedName(*at))
			if err != nil {
				return err
			}
			chain = append(chain, record)
			at = after
		}
		if len(chain) == 0 {
			return ErrEvsUnsettledGone
		}
		// the oldest first, so a kill between two leaves the newest, which stands for the rest, still to be chosen on
		for _, record := range slices.Backward(chain) {
			record.Settled = true
			err := self.writeRecord(store, record)
			if err == nil {
				err = self.dropSettledWithLock(store, record)
			}
			if err != nil {
				// the next load finishes what the store holds
				self.loaded = false
				return err
			}
			delete(self.unsettled, record.QueueId)
			self.conflicts -= 1
		}
		self.countUnsettledWithLock()
		return nil
	}()
	if err != nil {
		return err
	}
	self.changed()
	return nil
}

// The newest version of record's path in the store.
func (self *EvsClient) unsettledTheirs(ctx context.Context, record *evsQueueRecord) (*EvsUnsettledTheirs, error) {
	readCtx, cancel := context.WithTimeout(ctx, evsUnsettledReadTimeout)
	defer cancel()
	history, err := self.Repo(record.RepoId).History(readCtx, &EvsReadArgs{
		RefName: record.RefName, Path: record.Writes[0].Path, NewestLife: true, VersionCount: 1,
	})
	if errors.Is(err, ErrEvsPathAbsent) || err == nil && len(history.Versions) == 0 {
		return &EvsUnsettledTheirs{Removed: true}, nil
	}
	if err != nil {
		return nil, err
	}
	newest := history.Versions[0]
	return &EvsUnsettledTheirs{
		Version: newest.Version, Removed: newest.Removed, Time: newest.Time, SignerSidecarId: newest.SignerSidecarId,
		Versionless: newest.Versioning != uint32(protocol.EvsVersioning_EVS_VERSIONING_KEPT),
	}, nil
}

// The files changed here while the holder was away that changed there too, in the order made, each with both versions. A
// store that can't be read now leaves each row's Theirs nil and says why in TheirsErr.
func (self *EvsClient) UnsettledChanges(ctx context.Context) ([]*EvsUnsettledChange, error) {
	queue := self.writeQueue()
	records, err := queue.unsettledRecords()
	if err != nil {
		return nil, err
	}
	changes := []*EvsUnsettledChange{}
	// the holder is away for every row once it was for one
	var away error
	for _, record := range records {
		write := record.Writes[0]
		change := &EvsUnsettledChange{
			QueueId: record.QueueId, RepoId: record.RepoId, RefName: bytes.Clone(record.RefName), Path: write.Path,
			Made: time.UnixMilli(record.MadeMs).UTC(), Removed: write.Remove, AgentId: record.AgentId, TheirsErr: away,
		}
		if write.Content != nil {
			change.Size = write.Content.Size
		}
		if away == nil {
			change.Theirs, change.TheirsErr = self.unsettledTheirs(ctx, record)
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if _, offline := EvsHolderOfflineOf(change.TheirsErr); offline || errors.Is(change.TheirsErr, context.DeadlineExceeded) {
				away = change.TheirsErr
			}
		}
		if change.Removed && change.Theirs != nil && change.Theirs.Removed {
			if err := queue.settle(record.QueueId); err != nil && !errors.Is(err, ErrEvsUnsettledGone) {
				return nil, err
			}
			continue
		}
		changes = append(changes, change)
	}
	return changes, nil
}

// Writes one version of an unsettled change to out: mine, this device's, or theirs, the store's at version, as
// UnsettledChanges showed it. A version past maxByteCount, where that isn't 0, is refused with ErrEvsReadTooLarge before
// anything is written.
func (self *EvsClient) ReadUnsettledChange(ctx context.Context, queueId Id, side string, version uint64, maxByteCount int64, out io.Writer) error {
	queue := self.writeQueue()
	record, err := queue.unsettledRecord(queueId)
	if err != nil {
		return err
	}
	write := record.Writes[0]
	switch side {
	case EvsConflictMine:
		if write.Remove || write.Content == nil {
			return ErrEvsUnsettledRemoved
		}
		if needs, err := self.needsReceipt(record.RepoId); err != nil {
			return err
		} else if needs {
			// as a read of a waiting change (evs_queue_read.go): it has no committed object for a receipt to name
			return ErrEvsReceiptGate
		}
		if maxByteCount != 0 && maxByteCount < write.Content.Size {
			return ErrEvsReadTooLarge
		}
		blob, err := queue.contentBlob(record.RepoId, record.QueueId, write.Content, self.newBlobBudget())
		if err != nil {
			return err
		}
		defer blob.Close()
		_, err = io.Copy(out, blob.Reader())
		return err
	case EvsConflictTheirs:
		if version == 0 {
			return ErrEvsUnsettledRemoved
		}
		_, err := self.Repo(record.RepoId).ReadVersion(ctx, &EvsReadArgs{
			RefName: record.RefName, Path: write.Path, Version: version, MaxByteCount: maxByteCount, NoWait: true,
		}, out)
		if errors.Is(err, ErrEvsCollected) {
			// a path that keeps no old versions was written again
			return ErrEvsUnsettledMoved
		}
		return err
	}
	return ErrEvsUnsettledChoice
}

// The person's choice on an unsettled change: mine, theirs or both. version is the store's version the person was shown;
// nil is theirs alone, for a version that couldn't be read, and drops the version here unseen beside the other. The change is
// settled once its write is committed or kept in the queue; an error leaves it as it was.
func (self *EvsClient) SettleChange(ctx context.Context, queueId Id, take string, version *uint64) (*EvsSettledChange, error) {
	queue := self.writeQueue()
	queue.settleLock.Lock()
	defer queue.settleLock.Unlock()
	record, err := queue.unsettledRecord(queueId)
	if err != nil {
		return nil, err
	}
	settled := &EvsSettledChange{}
	switch {
	case take == EvsConflictTheirs && version == nil:
	case take == EvsConflictTheirs:
		theirs, err := self.unsettledTheirs(ctx, record)
		if err != nil {
			return nil, err
		}
		if theirs.Version != *version {
			return nil, ErrEvsUnsettledMoved
		}
	case take == EvsConflictMine && version != nil:
		if settled, err = self.writeUnsettled(ctx, record, record.Writes[0].Path, *version); err != nil {
			return nil, err
		}
	case take == EvsConflictBoth:
		if record.Writes[0].Remove {
			return nil, ErrEvsUnsettledRemoved
		}
		for index := 1; ; index += 1 {
			// held to a path the store shows nothing of, so a copy never replaces a file
			settled, err = self.writeUnsettled(ctx, record, evsUnsettledCopyPath(record.Writes[0].Path, index), 0)
			if err == nil {
				break
			}
			taken := errors.Is(err, ErrEvsUnsettledMoved) || errors.Is(err, ErrEvsUnsettledWaits)
			if !taken || index == evsUnsettledCopyCount {
				return nil, err
			}
		}
	default:
		return nil, ErrEvsUnsettledChoice
	}
	if err := queue.settle(queueId); err != nil {
		return nil, err
	}
	return settled, nil
}

// Writes the version here to filePath, held to version, with the provenance it was made with: an agent's change stays the
// agent's, and what a run read stays marked, whoever chose it.
func (self *EvsClient) writeUnsettled(ctx context.Context, record *evsQueueRecord, filePath string, version uint64) (*EvsSettledChange, error) {
	waiting, err := self.QueueWaiting(false)
	if err != nil {
		return nil, err
	}
	for _, entry := range waiting {
		if entry.RepoId == record.RepoId && slices.Contains(entry.Paths, filePath) &&
			bytes.Equal(evsQueueRefName(entry.RefName), evsQueueRefName(record.RefName)) {
			return nil, ErrEvsUnsettledWaits
		}
	}
	write := record.Writes[0]
	args := &EvsWriteArgs{
		RefName: record.RefName, AgentId: record.AgentId, Tainted: record.Tainted, LimitedUse: record.LimitedUse, Path: filePath,
		Mode: write.Mode, Remove: write.Remove, Versioning: write.Versioning, ForceCheckpoint: write.ForceCheckpoint, IfBaseVersion: &version,
	}
	if !write.Remove {
		if write.Content == nil {
			return nil, ErrEvsQueueContent
		}
		blob, err := self.writeQueue().contentBlob(record.RepoId, record.QueueId, write.Content, self.newBlobBudget())
		if err != nil {
			return nil, err
		}
		defer blob.Close()
		args.Content, args.Size = blob.Reader(), blob.Size()
	}
	result, err := self.Repo(record.RepoId).Write(ctx, args)
	if evsQueueConflictOf(err) {
		return nil, fmt.Errorf("%w: %w", ErrEvsUnsettledMoved, err)
	}
	if err != nil {
		return nil, err
	}
	return &EvsSettledChange{Path: filePath, Queued: result.Queued}, nil
}

// The name of a copy beside filePath: "notes (copy).md", then "notes (copy 2).md".
func evsUnsettledCopyPath(filePath string, index int) string {
	directory, name := path.Split(filePath)
	ending := path.Ext(name)
	if ending == name {
		// a dot file's name is no ending
		ending = ""
	}
	mark := " (copy)"
	if 1 < index {
		mark = fmt.Sprintf(" (copy %d)", index)
	}
	return directory + strings.TrimSuffix(name, ending) + mark + ending
}
