//go:build !ios_extension

// What a person wrote here while the store's holder was away and that didn't land (evs_queue.go; §11.11's queue row,
// D-SDK-37; owner decision 1466): the file changed there too, so both versions stand and the person chooses, or the store
// refused the change for good, because a share ended or a rule changed, say. Until the person decides, this device holds
// the only copy of what was written here, so the queue keeps it past its delivery.
//
//	kept      a queued write of one path, in a repo where people keep files (evsQueueKeepsFile), that delivery ended in a
//	          conflict or refused: its record and its content stay in the evs component's store, sealed as the queue's are,
//	          outside the cache's cap and QueueOutcomeKeep. A write that a caller was still waiting for is that caller's, who
//	          has the content: nothing is kept of it
//	listed    UnsettledChanges: one row per file change, with why it didn't land (Reason) and what the person can choose
//	          (Choices). A changed file has the newest version in the store beside it. A change based on an earlier kept one
//	          stands for both, since whoever wrote it had the earlier one before them, and didn't land for the earlier one's
//	          reason. Both removed the path: nothing is left to choose, and the row goes by itself
//	read      ReadUnsettledChange: either version's content; a refused change has its own alone
//	settled   SettleChange, for a changed file: mine writes this device's version over the version the person was shown, never
//	          over a later one (ErrEvsUnsettledMoved); both writes it beside, under a name of its own; theirs writes nothing.
//	          For a refused one: delete, since the store would refuse it again. Each then drops what was kept here. The write
//	          is a queue write like any other: with the holder away again it waits, and it may end here again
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
	// A choice SettleChange does not take, or not for this change (EvsUnsettledChange.Choices).
	ErrEvsUnsettledChoice = errors.New("evs: not a choice for that change")
)

// The two versions of a file changed on both sides, the choice that keeps both, and a refused change's one choice.
const (
	EvsConflictMine   = "mine"
	EvsConflictTheirs = "theirs"
	EvsConflictBoth   = "both"
	EvsConflictDelete = "delete"
)

// Why a change didn't land.
const (
	// The file changed in the store too.
	EvsUnsettledReasonChanged = "changed"
	// This device may not write there, or not any more.
	EvsUnsettledReasonNotAllowed = "not_allowed"
	// The repository is deleted, or isn't shared with this device any more.
	EvsUnsettledReasonRepositoryGone = "repository_gone"
	// The store or its plan had no room for it.
	EvsUnsettledReasonNoRoom = "no_room"
	// The store takes no such file in that place: a folder has its name, or the name is kept for sidecar's own files.
	EvsUnsettledReasonNotStorable = "not_storable"
	// It was sent again and again and never answered.
	EvsUnsettledReasonFailed = "failed"
	// Anything else the store refused, by Code.
	EvsUnsettledReasonRefused = "refused"
)

const (
	// The most one look at the store's version takes, so an unreachable holder holds up no list.
	evsUnsettledReadTimeout = 20 * time.Second
	// The names a copy tries beside the file.
	evsUnsettledCopyCount = 20
)

// A change made here that didn't land, and that the person hasn't decided on yet.
type EvsUnsettledChange struct {
	QueueId Id
	RepoId  Id
	// nil for main
	RefName []byte
	// Never logged (I-13).
	Path string
	// Why it didn't land, an EvsUnsettledReason, and evs's or the queue's own code, for support.
	Reason string
	Code   string
	// What SettleChange takes for it now, in the order to show them.
	Choices []string

	// The version here: when it was made, its size, whether it removed the file, and the agent it was made for, nil for the
	// person's own.
	Made    time.Time
	Size    int64
	Removed bool
	AgentId *Id

	// EvsUnsettledReasonChanged alone: the newest version in the store, nil where it couldn't be read now, for TheirsErr.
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

// Whether a file change that doesn't land keeps its content for the person: one path's write in a repo where people keep
// files, outside the paths only sidecar's own writers use. A record whose repo nothing told the kind of is kept, since
// dropping it can't be taken back.
func evsQueueKeepsFile(repo *EvsRepo, record *evsQueueRecord) bool {
	if record.Kind != EvsQueueKindFile || len(record.Writes) != 1 || len(record.Joining) != 0 || len(record.Released) != 0 {
		return false
	}
	if evsVersioningRuleExempt(record.RefName, record.Writes[0].Path) {
		return false
	}
	if record.PeoplesRepo {
		return true
	}
	kind, err := repo.repoKind()
	return err != nil || kind == protocol.RepoKind_REPO_KIND_GENERAL
}

// Counts the changes the person has to decide on: a kept change that a later kept one was based on is that one's.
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

// The code the store refused a kept change for good with, or the one it was based on; "" where the file changed there.
func (self *evsQueueRecord) refusal() string {
	if self.State == EvsQueueRefused {
		return self.Code
	}
	return self.BaseRefused
}

// The records the person has to decide on, in the order made.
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

// The kept record of queueId, ErrEvsUnsettledGone where the person has none to decide on.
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

// Ends the choice on queueId and on the kept changes it was based on, what they kept here dropped. With alone
// those it was based on stay, for the person to decide on.
func (self *evsQueue) settle(queueId Id, alone bool) error {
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
			if alone {
				break
			}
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
			if record.State == EvsQueueRefused {
				self.refused -= 1
			} else {
				self.conflicts -= 1
			}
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

// Why record didn't land. What the network's settings say now goes before the store's code: a share that ended is why a
// write there was refused, or never answered.
func (self *EvsClient) unsettledReason(record *evsQueueRecord) string {
	if record.refusal() == "" {
		return EvsUnsettledReasonChanged
	}
	if state, err := self.verifier.config(); err == nil {
		if state.Repo(record.RepoId) == nil {
			return EvsUnsettledReasonRepositoryGone
		}
		if identity := self.args.Identity(); identity != nil && !slices.Contains(state.RepoWriters(record.RepoId), identity.SidecarId) {
			return EvsUnsettledReasonNotAllowed
		}
	}
	switch record.refusal() {
	case "REPO_DELETED", "NOT_FOUND":
		return EvsUnsettledReasonRepositoryGone
	case "SCOPE":
		return EvsUnsettledReasonNotAllowed
	case "QUOTA_PAYMENT", "QUOTA_LIMIT", "CLUSTER_FULL", "RESOURCE_EXHAUSTED":
		return EvsUnsettledReasonNoRoom
	case EvsQueueCodeInvalid:
		return EvsUnsettledReasonNotStorable
	case EvsQueueCodeFailed:
		return EvsUnsettledReasonFailed
	}
	return EvsUnsettledReasonRefused
}

// What SettleChange takes for change now.
func evsUnsettledChoices(change *EvsUnsettledChange) []string {
	if change.Reason != EvsUnsettledReasonChanged {
		return []string{EvsConflictDelete}
	}
	choices := []string{}
	if change.Theirs != nil {
		choices = append(choices, EvsConflictMine)
	}
	choices = append(choices, EvsConflictTheirs)
	if !change.Removed {
		choices = append(choices, EvsConflictBoth)
	}
	return choices
}

// The changes made here that didn't land and that the person hasn't decided on, in the order made. A changed file has both
// versions; a store that can't be read now leaves its Theirs nil and says why in TheirsErr. For a refused change nothing is
// asked of the store.
func (self *EvsClient) UnsettledChanges(ctx context.Context) ([]*EvsUnsettledChange, error) {
	return self.unsettledChanges(ctx, nil)
}

// UnsettledChanges, of queueId alone where it isn't nil: none where nothing is left to decide on it.
func (self *EvsClient) unsettledChanges(ctx context.Context, queueId *Id) ([]*EvsUnsettledChange, error) {
	queue := self.writeQueue()
	records, err := queue.unsettledRecords()
	if err != nil {
		return nil, err
	}
	changes := []*EvsUnsettledChange{}
	// the holder is away for every row once it was for one
	var away error
	for _, record := range records {
		if queueId != nil && *queueId != record.QueueId {
			continue
		}
		write := record.Writes[0]
		change := &EvsUnsettledChange{
			QueueId: record.QueueId, RepoId: record.RepoId, RefName: bytes.Clone(record.RefName), Path: write.Path,
			Reason: self.unsettledReason(record), Code: cmp.Or(record.refusal(), record.Code),
			Made: time.UnixMilli(record.MadeMs).UTC(), Removed: write.Remove, AgentId: record.AgentId,
		}
		if write.Content != nil {
			change.Size = write.Content.Size
		}
		switch {
		case record.refusal() != "":
		case away != nil:
			change.TheirsErr = away
		default:
			change.Theirs, change.TheirsErr = self.unsettledTheirs(ctx, record)
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if _, offline := EvsHolderOfflineOf(change.TheirsErr); offline || errors.Is(change.TheirsErr, context.DeadlineExceeded) {
				away = change.TheirsErr
			}
		}
		if change.Removed && change.Theirs != nil && change.Theirs.Removed {
			if err := queue.settle(record.QueueId, false); err != nil && !errors.Is(err, ErrEvsUnsettledGone) {
				return nil, err
			}
			continue
		}
		change.Choices = evsUnsettledChoices(change)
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
		if !record.PeoplesRepo {
			// people's files need no receipt, and their repo's row may be gone; any other as a read of a waiting change
			// (evs_queue_read.go): it has no committed object for a receipt to name
			if needs, err := self.needsReceipt(record.RepoId); err != nil {
				return err
			} else if needs {
				return ErrEvsReceiptGate
			}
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
		if record.refusal() != "" {
			return ErrEvsUnsettledChoice
		}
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

// The person's choice on an unsettled change: mine, theirs or both for a changed file, delete for a refused one. version is the
// store's version the person was shown; nil is theirs alone, for a version that couldn't be read, and drops the version here
// unseen beside the other. The change is settled once its write is committed or kept in the queue; an error leaves it as it
// was.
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
	case (record.refusal() != "") != (take == EvsConflictDelete):
		return nil, ErrEvsUnsettledChoice
	case take == EvsConflictDelete:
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
	if err := queue.settle(queueId, false); err != nil {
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
