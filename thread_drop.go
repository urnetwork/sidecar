//go:build !ios_extension && !sidecar_http

// Drop first binds an inventory, then seals it in the member's vault and verifies the committed copy
// through the same reader as Restore. No model, hook or display string can invoke the holder's removal.
package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// File names and sizes are visible, contents and recovery data never are.
type ThreadDropFile struct {
	Name  string `json:"name"`
	Size  int64  `json:"size"`
	State string `json:"state"`
	// State by name, one of threadDropChange's values, and whether the change is that the file went. An app words it (T37)
	Change  string `json:"change,omitempty"`
	Deleted bool   `json:"deleted,omitempty"`
}

// The state of a file the removal deletes and no archive keeps.
const threadDropIgnoredState = "Ignored, will be deleted without an archive"

// The inventory the person is approving. Restore also shows its original deadline.
type ThreadDropPreview struct {
	Holder             string           `json:"holder"`
	Repository         string           `json:"repository"`
	Branch             string           `json:"branch,omitempty"`
	Worktree           string           `json:"worktree,omitempty"`
	Tip                string           `json:"tip,omitempty"`
	Commits            []string         `json:"commits,omitempty"`
	Stashes            []string         `json:"stashes,omitempty"`
	Files              []ThreadDropFile `json:"files,omitempty"`
	Inventory          string           `json:"inventory"`
	ArchiveBytes       int64            `json:"archiveBytes"`
	RestoreUntilMillis int64            `json:"restoreUntilMillis,omitempty"`
}

// A single holder's private operation journal. Persist each phase before the corresponding action.
// The receipt links the immutable ciphertext and the exact thread's approval. ClosedMillis never moves.
type threadDropJournal struct {
	Receipt         threadArchiveReceipt
	Phase           string
	DroppedRevision Id
	RemovingMillis  int64
}

// Private in-memory state of a single preview or application.
type threadDropDecision struct {
	// where the work lies: this device's own folders, or an enclave's container
	files threadDropFiles
	// the enclave that held the work stopped and its disk is no more: only the record is left to close
	gone     bool
	journal  threadDropJournal
	snapshot *threadDropSnapshot
	raw      []byte
}

// An actor is constructed only inside the holder. Folder registration is checked on inspection and again on use.
// name is the device's in the member's signed config, empty where it has none, and asker says whether a device's own
// record of the person's drop counts as their act.
type threadDrops struct {
	name          func(device Id) string
	asker         func(device Id) bool
	operationLock sync.Mutex
	store         func() (*ThreadStore, error)
	stateLock     sync.Mutex
	wake          chan struct{}
	resolve       threadArchiveResolve
	// has this device erase in the vault, before an archive it will have to erase is written; nil where it already does
	admin    func(ctx context.Context) error
	local    threadFoldersLocal
	clock    Clock
	settings *ThreadSettings
	files    threadDropFiles
	// the files of the enclave of the person's that writes as holder, nil where none does (thread_container_work.go)
	container func(ctx context.Context, holder Id) *threadContainerFiles
	// carries out the drops made on another device (thread_drop_waiting.go); nil where none can come
	waiting func(ctx context.Context) error
	// the waiting versions a read of the review already woke the monitor for
	noticeLock sync.Mutex
	noticed    map[Id]bool
}

// Operations confined to the named holder and its registered folders.
type threadDropFiles interface {
	inspect(ctx context.Context, t *Thread) (*threadDropSnapshot, error)
	remove(ctx context.Context, t *Thread, snapshot *threadDropSnapshot) error
	restorable(ctx context.Context, t *Thread, snapshot *threadDropSnapshot) error
	restore(ctx context.Context, t *Thread, snapshot *threadDropSnapshot) error
	// Puts back what is missing of work whose removal or restoration stopped on its way (thread_drop_settle.go). False, and
	// nothing written, where something else stands in its place by now.
	settle(ctx context.Context, t *Thread, snapshot *threadDropSnapshot) (bool, error)
}

// A preexisting journal is never silently replaced. Each restoration cycle gets a new archive identity.
const threadDropJournalPrefix = "thread-drop-"

// Keep the sealed receipt under the same random identity across each phase.
func (self *threadDropJournal) name() string {
	return threadDropJournalPrefix + threadReviewId(self.Receipt.Label.Archive)
}

// Commit the next complete phase atomically before proceeding.
func (self *threadDrops) save(j *threadDropJournal) error {
	store, err := self.local.threadFoldersStore()
	if err != nil {
		return err
	}
	writer, err := store.Create(j.name())
	if err != nil {
		return err
	}
	defer writer.Close()
	if err := json.NewEncoder(writer).Encode(j); err != nil {
		return err
	}
	return writer.Commit()
}

// Consume to authenticated EOF. An incomplete file cannot supply a key or authority.
func (self *threadDrops) journals() ([]*threadDropJournal, error) {
	store, err := self.local.threadFoldersStore()
	if err != nil {
		return nil, err
	}
	entries, err := store.List(threadDropJournalPrefix)
	if err != nil {
		return nil, err
	}
	var list []*threadDropJournal
	for _, entry := range entries {
		reader, err := store.Open(entry.Name)
		if err != nil {
			return nil, err
		}
		raw, err := io.ReadAll(reader)
		reader.Close()
		if err != nil {
			return nil, err
		}
		j := &threadDropJournal{}
		if json.Unmarshal(raw, j) != nil || j.name() != entry.Name {
			return nil, ErrThreadVaultUnavailable
		}
		list = append(list, j)
	}
	return list, nil
}

// The usable window starts on confirmed removal. Restore cannot reset it.
func (self *threadDrops) cleanup(ctx context.Context) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	list, err := self.journals()
	if err != nil {
		return err
	}
	var pending error
	expired := []*threadDropJournal{}
	for _, j := range list {
		r := &j.Receipt
		if r.UntilMillis == 0 || self.clock.Now().UnixMilli() < r.UntilMillis {
			continue
		}
		clear(r.Key)
		r.Key = nil
		if err := self.save(j); err != nil {
			pending = errors.Join(pending, err)
			continue
		}
		expired = append(expired, j)
	}
	for _, j := range expired {
		if err := j.Receipt.expire(ctx, self.resolve, self.clock.Now()); err != nil {
			pending = errors.Join(pending, err)
			continue
		}
		store, err := self.local.threadFoldersStore()
		if err != nil {
			return errors.Join(err, pending)
		}
		pending = errors.Join(pending, store.Remove(j.name()))
	}
	return pending
}

// The device's name as the person knows it, else its id.
func (self *threadDrops) deviceName(device Id) string {
	if self.name != nil {
		if name := self.name(device); name != "" {
			return name
		}
	}
	return threadReviewId(device)
}

// Has the monitor look at this device's drops again soon.
func (self *threadDrops) rouse() {
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// The name of the device or the enclave that holds a thread's work, as the person knows it.
func (self *threadDrops) holderName(ctx context.Context, holder Id) string {
	if self.container != nil {
		if container := self.container(ctx, holder); container != nil {
			return container.name
		}
	}
	return self.deviceName(holder)
}

// The container that holds a thread's work, nil for a folder: only a device that archives for itself reaches one.
func (self *threadDrops) containerOf(ctx context.Context, place threadArchivePlace, holder Id) *threadContainerFiles {
	if self.container == nil || holder == (Id{}) || holder == place.Holder {
		return nil
	}
	return self.container(ctx, holder)
}

// The files a journal of this device's own drop is about, the enclave's where its thread names one.
func (self *threadDrops) filesOf(ctx context.Context, place threadArchivePlace, t *Thread) threadDropFiles {
	if t.Source.SidecarId != nil {
		if container := self.containerOf(ctx, place, *t.Source.SidecarId); container != nil {
			return container
		}
	}
	return self.files
}

// What a drop that waits on another device says in the thread's next step.
const threadDropWaits = "Drop waits for "

// A drop of another device's work is a request, never a remote removal command: the holder archives and removes it when
// it is next online (thread_drop_waiting.go), and asks again where it holds more than this sheet could show.
func (self *threadWorkHost) previewDrop(ctx context.Context, d *threadDecision, choice *ThreadChoice) error {
	drops := self.drops
	if drops == nil {
		return ErrThreadVaultUnavailable
	}
	v := d.version
	t := v.Thread
	place, _, err := drops.resolve()
	if err != nil {
		return err
	}
	holder := threadHolder(v)
	container := drops.containerOf(ctx, place, holder)
	if container != nil && t.What == ThreadWhatWorkspace {
		// EVS holds it, not the enclave
		container = nil
	}
	ended := container != nil && container.gone && choice.Verb == ThreadDrop
	if (t.Unverified || t.What == ThreadWhatUnreadable) && !ended {
		// no check will ever read a stopped enclave's repository
		return ErrThreadReviewChanged
	}
	switch t.What {
	case ThreadWhatUnpushed, ThreadWhatUnmerged, ThreadWhatWorktree, ThreadWhatStash, ThreadWhatUncommitted, ThreadWhatUnreadable:
	case ThreadWhatWorkspace:
		if v.Flagged || v.Pending || v.Forked {
			return ErrThreadReviewChanged
		}
	default:
		return ErrThreadNeedsOwner
	}
	if holder == (Id{}) {
		return ErrThreadVaultUnavailable
	}
	holderId, holderName := threadReviewId(holder), drops.deviceName(holder)
	files, keeperName := drops.files, holderName
	var snapshot *threadDropSnapshot
	if container != nil {
		files, holderName, keeperName = container, container.name, drops.deviceName(place.Holder)
		if choice.Verb == ThreadDrop {
			snapshot, err = container.inspect(ctx, t)
			if err != nil && !errors.Is(err, errThreadContainerUnreachable) {
				return threadDropRefused(err, drops.settings)
			}
		}
	}
	drops.stateLock.Lock()
	unlock := sync.OnceFunc(drops.stateLock.Unlock)
	defer unlock()
	if ended {
		if choice.ClosePull {
			return ErrThreadNoSession
		}
		d.work.drop = &threadDropDecision{gone: true}
		d.preview.note(ThreadNote{Id: ThreadNotePullDropped, Count: threadKeptDays(drops.settings.DroppedKept)},
			container.unreachable("archive")+" or remove, so only this thread is dropped. Restore the thread within 30 days.")
		d.preview.Loss = &ThreadDropPreview{Holder: holderId, Repository: t.Where.Repository, Branch: t.Where.Branch, Worktree: t.Where.Worktree}
		return nil
	}
	if holder != place.Holder && (container == nil || choice.Verb == ThreadDrop && snapshot == nil) {
		if choice.ClosePull {
			return ErrThreadNoSession
		}
		if choice.Verb != ThreadDrop {
			return ErrThreadNoSession
		}
		carrier := "It archives this work and then removes it when it is next online. Restore ends 30 days after removal."
		if container != nil {
			carrier = "This device archives the work and then removes it once the enclave can be reached. Restore ends 30 days after removal."
		}
		d.preview.note(ThreadNote{Id: ThreadNoteDropWaits, Text: holderId}, threadDropWaits+holderName, carrier,
			"It asks you again if the work changed, or if removing it would delete files no archive keeps.")
		loss := &ThreadDropPreview{Holder: holderId, Repository: t.Where.Repository, Branch: t.Where.Branch, Worktree: t.Where.Worktree}
		if t.Where.Oid != nil {
			loss.Tip = t.Where.Oid.String()
		}
		for _, name := range t.Where.Paths {
			d.preview.Lines = append(d.preview.Lines, name)
		}
		d.preview.Loss = loss
		return nil
	}
	j, err := drops.journals()
	if err != nil {
		return err
	}
	if container != nil {
		// no other sheet waits for an enclave's answer
		unlock()
	}
	op := &threadDropDecision{files: files, snapshot: snapshot}
	d.work.drop = op
	if choice.Verb == ThreadRestore {
		for _, entry := range j {
			if entry.Receipt.Label.Thread != t.Id || entry.DroppedRevision != v.EntryId {
				continue
			}
			if entry.Phase == "restoring" || entry.Phase == "reopening" {
				d.preview.block(ThreadBlockedReturning, keeperName, "This is on its way back. "+keeperName+" goes on with it by itself")
				return nil
			}
			if entry.Phase == "dropped" {
				op.journal = *entry
				break
			}
		}
		receipt := &op.journal.Receipt
		if container != nil && (container.gone || receipt.Label.Place == (threadArchivePlace{}) && v.WriterSidecarId == place.Holder) {
			d.preview.block(ThreadBlockedEnclave, container.name, container.unreachable("restore"))
			return nil
		}
		if container != nil && receipt.Label.Place == (threadArchivePlace{}) {
			dropper := drops.deviceName(v.WriterSidecarId)
			d.preview.block(ThreadBlockedOtherDevice, dropper, "Restore this on "+dropper+", which dropped it and holds its archive's key")
			return nil
		}
		if receipt.Label.Place != place || receipt.ClosedMillis != t.Close.AtMillis || receipt.UntilMillis != time.UnixMilli(t.Close.AtMillis).Add(drops.settings.DroppedKept).UnixMilli() {
			return ErrThreadNotFound
		}
		op.raw, err = receipt.read(ctx, drops.resolve, drops.clock.Now(), drops.settings.ArchiveByteCount)
		if err != nil {
			return err
		}
		op.snapshot, err = readThreadDropSnapshot(op.raw, t)
		if err != nil {
			return err
		}
		err := files.restorable(ctx, t, op.snapshot)
		if container != nil && errors.Is(err, errThreadContainerUnreachable) {
			d.preview.block(ThreadBlockedEnclave, container.name, container.unreachable("restore"))
			return nil
		}
		if err != nil {
			return err
		}
		d.preview.note(ThreadNote{Id: ThreadNoteRestores, Text: holderId}, "Restore on "+holderName+" without replacing any existing work")
		d.preview.Lines = append(d.preview.Lines, threadRestoreLines(t.What)...)
	} else {
		for _, entry := range j {
			if entry.Receipt.Label.Thread == t.Id && !entry.Receipt.Restored && entry.Phase != "retired" {
				return ErrThreadReviewChanged
			}
		}
		if op.snapshot == nil {
			op.snapshot, err = files.inspect(ctx, t)
			if err != nil {
				return threadDropRefused(err, drops.settings)
			}
		}
		op.raw, err = json.Marshal(op.snapshot)
		if err != nil {
			return err
		}
		if int64(len(op.raw)) > drops.settings.ArchiveByteCount {
			return threadDropRefused(ErrGitWorkspaceFull, drops.settings)
		}
		if _, err := readThreadDropSnapshot(op.raw, t); err != nil {
			return err
		}
		op.journal.Receipt.Label = threadArchiveLabel{Place: place, Thread: t.Id, Revision: v.EntryId, Inventory: sha256.Sum256(op.raw)}
		d.preview.note(ThreadNote{Id: ThreadNoteArchived, Text: threadReviewId(place.Holder), Count: threadKeptDays(drops.settings.DroppedKept)},
			"Archive first. Ignored files are excluded.",
			"Restore requires this same device and its protected local key ("+keeperName+").",
			"Losing this device or key can permanently lose this work. Restore ends 30 days after removal.")
		if len(op.snapshot.Held) != 0 {
			d.preview.note(ThreadNote{Id: ThreadNoteArchivePartial}, "This repository is too large to archive whole. The archive keeps what only this work has, and Restore needs the repository for the rest.")
		}
		if container != nil {
			d.preview.note(ThreadNote{Id: ThreadNoteEnclaveEnds, Text: holderName}, "Restore puts this back in "+holderName+", and only until that enclave is stopped: its disk ends then.")
		}
	}
	loss := op.snapshot.Loss
	loss.Holder = holderId
	loss.Inventory = hex.EncodeToString(op.journal.Receipt.Label.Inventory[:])
	loss.ArchiveBytes = int64(len(op.raw))
	loss.RestoreUntilMillis = op.journal.Receipt.UntilMillis
	d.preview.Loss = &loss
	d.preview.Lines = append(d.preview.Lines, loss.Repository)
	if loss.Branch != "" {
		d.preview.Lines = append(d.preview.Lines, "Branch "+loss.Branch)
	}
	if loss.Worktree != "" {
		d.preview.Lines = append(d.preview.Lines, "Worktree "+loss.Worktree)
	}
	for _, id := range loss.Commits {
		d.preview.Lines = append(d.preview.Lines, "Unique commit "+id)
	}
	for _, id := range loss.Stashes {
		d.preview.Lines = append(d.preview.Lines, "Stash "+id)
	}
	for _, file := range loss.Files {
		d.preview.Lines = append(d.preview.Lines, fmt.Sprintf("%s  %s  %d bytes", file.State, file.Name, file.Size))
	}
	d.preview.note(ThreadNote{Id: ThreadNoteArchiveBytes, Count: int64(len(op.raw))},
		fmt.Sprintf("Archive uses %d bytes before encryption and padding", len(op.raw)))
	if choice.Backlog != "" && t.Where.PullRequest != "" {
		d.preview.note(ThreadNote{Id: ThreadNotePullOpen}, "The pull request will stay open. Close it on its host.")
		return nil
	}
	return nil
}

// The current thread and a fresh reinspection both have to agree at the last possible moment. A failure
// between the file operation and the record append leaves a durable receipt for reconciliation.
func (self *threadWorkHost) applyDrop(ctx context.Context, d *threadDecision, choice *ThreadChoice) error {
	drops := self.drops
	if drops == nil || d.version == nil || d.preview.Loss == nil {
		return ErrThreadInvalid
	}
	op := d.work.drop
	v := d.version
	if op == nil {
		holder, err := threadReviewParseId(d.preview.Loss.Holder)
		if err != nil || choice.Verb != ThreadDrop {
			return ErrThreadInvalid
		}
		now := d.store.Now()
		// the thread itself keeps the wait: the holder carries the drop out when it is back (thread_drop_waiting.go)
		waiting, err := HoldWait(&HarnessWait{Row: "K-99", Cause: HarnessWaitDevice, Holds: HarnessWaitHoldsCall,
			On: cmp.Or(drops.holderName(ctx, holder), "the device that holds the work")}, now)
		if err != nil {
			return err
		}
		_, err = d.store.changeReviewed(ctx, v.Thread.Id, &v.EntryId, RecordSourceApprover, func(t *Thread) error {
			t.Source.SidecarId = &holder
			t.DropMillis = waiting.Started.UnixMilli()
			t.Next = threadTextCut(threadDropWaits+waiting.On, drops.settings.NextMaxCharCount)
			return nil
		})
		if err == nil {
			// this device carries out a drop of an enclave's work
			drops.rouse()
		}
		return err
	}
	if op.gone {
		_, err := d.mark(ctx, ThreadStateDropped, ThreadEvidenceDropped, threadDroppedGone)
		return err
	}
	drops.operationLock.Lock()
	defer drops.operationLock.Unlock()
	defer drops.rouse()
	restoring := choice.Verb == ThreadRestore
	if !restoring {
		if err := drops.seal(ctx, op); err != nil {
			return err
		}
	}
	return drops.commitDrop(ctx, d, restoring)
}

// With the operation lock held, change exactly one inventory under the sealed archive receipt. A folder of this device's
// changes with its thread, in one step. An enclave's agents can hold its answer up, which nothing here but another drop
// waits for: its work changes with neither the threads nor the journals locked, and then the thread. What comes between
// the two is reconcileOne's.
func (self *threadDrops) commitDrop(ctx context.Context, d *threadDecision, restoring bool) error {
	drops := self
	op := d.work.drop
	v := d.version
	journal := &op.journal
	receipt := &journal.Receipt
	_, held := op.files.(*threadContainerFiles)
	keep := func() error {
		if held {
			drops.stateLock.Lock()
			defer drops.stateLock.Unlock()
		}
		return drops.save(journal)
	}
	change := func(t *Thread) error {
		plain, err := receipt.read(ctx, drops.resolve, drops.clock.Now(), drops.settings.ArchiveByteCount)
		if err != nil || !bytes.Equal(plain, op.raw) {
			return errors.Join(err, ErrThreadVaultUnavailable)
		}
		snapshot, err := readThreadDropSnapshot(plain, t)
		if err != nil {
			return err
		}
		if restoring {
			if !threadRestorable(t, drops.clock.Now(), drops.settings) || journal.DroppedRevision != v.EntryId {
				return ErrThreadReviewChanged
			}
			if err := op.files.restorable(ctx, t, snapshot); err != nil {
				return err
			}
			journal.Phase = "restoring"
			if err := keep(); err != nil {
				return err
			}
			if err := op.files.restore(ctx, t, snapshot); err != nil {
				return err
			}
			journal.Phase = "reopening"
		} else {
			fresh, err := op.files.inspect(ctx, t)
			if err != nil {
				return err
			}
			current, err := json.Marshal(fresh)
			if err != nil || !bytes.Equal(current, plain) {
				return ErrThreadReviewChanged
			}
			journal.Phase = "removing"
			journal.RemovingMillis = drops.clock.Now().UnixMilli()
			if err := keep(); err != nil {
				return err
			}
			if _, _, err := receipt.open(ctx, drops.resolve); err != nil {
				return err
			}
			if err := op.files.remove(ctx, t, snapshot); err != nil {
				if errors.Is(err, errThreadContainerKept) || errors.Is(err, errThreadDropKept) || drops.putBack(ctx, op.files, t, snapshot) {
					// all of the work stands, so this archive ends here and the work can be looked at again
					if held {
						drops.stateLock.Lock()
						defer drops.stateLock.Unlock()
					}
					if retireErr := drops.retire(journal); retireErr != nil {
						err = errors.Join(err, retireErr)
					}
				}
				return err
			}
			now := drops.clock.Now()
			receipt.ClosedMillis = now.UnixMilli()
			receipt.UntilMillis = now.Add(drops.settings.DroppedKept).UnixMilli()
			journal.Phase = "removed"
		}
		return keep()
	}
	record := func(t *Thread) error {
		journal.applyRecord(t, restoring)
		t.ActivityMillis = max(t.ActivityMillis, drops.clock.Now().UnixMilli())
		return nil
	}
	if held {
		// still the version the person decided on, which this reads from the vault
		current, err := d.store.changeReviewed(ctx, v.Thread.Id, &v.EntryId, RecordSourceApprover, func(*Thread) error { return nil })
		if err != nil {
			return err
		}
		if err := change(current.Thread.Clone()); err != nil {
			return err
		}
	}
	after, err := d.store.changeReviewed(ctx, v.Thread.Id, &v.EntryId, RecordSourceApprover, func(t *Thread) error {
		if !held {
			drops.stateLock.Lock()
			defer drops.stateLock.Unlock()
			if err := change(t); err != nil {
				return err
			}
		}
		return record(t)
	})
	if err != nil {
		return err
	}
	drops.stateLock.Lock()
	defer drops.stateLock.Unlock()
	if restoring {
		journal.Phase = "restored"
		receipt.Restored = true
	} else {
		journal.Phase = "dropped"
		journal.DroppedRevision = after.EntryId
	}
	return drops.save(journal)
}

// Whether all of t's work stands after a removal that stopped on its way, what it took put back. Where this says no, the
// monitor settles it.
func (self *threadDrops) putBack(ctx context.Context, files threadDropFiles, t *Thread, snapshot *threadDropSnapshot) bool {
	gone := t.Clone()
	gone.State = ThreadStateDropped
	whole, err := files.settle(ctx, gone, snapshot)
	return err == nil && whole
}

// Journal the holder key before upload. A partial write or incomplete authentication grants no removal.
func (self *threadDrops) seal(ctx context.Context, op *threadDropDecision) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	j := &op.journal
	journals, err := self.journals()
	if err != nil {
		return err
	}
	for _, prev := range journals {
		if prev.Receipt.Label.Thread == j.Receipt.Label.Thread && !prev.Receipt.Restored && prev.Phase != "retired" {
			return ErrThreadReviewChanged
		}
	}
	if self.admin != nil {
		if err := self.admin(ctx); err != nil {
			return err
		}
	}
	j.Receipt.Label.Archive = NewId()
	j.Phase = "writing"
	if err := j.Receipt.create(ctx, self.resolve, op.raw, func() error { return self.save(j) }); err != nil {
		return err
	}
	if err := self.save(j); err != nil {
		return err
	}
	plain, err := j.Receipt.read(ctx, self.resolve, self.clock.Now(), self.settings.ArchiveByteCount)
	if err != nil || !bytes.Equal(plain, op.raw) {
		return errors.Join(err, ErrThreadVaultUnavailable)
	}
	j.Phase = "verified"
	return self.save(j)
}

// Run at startup, each new close and the earliest future deadline. An offline cleanup retries at the
// normal monitor interval while Restore is already barred. No periodic traffic without a pending receipt.
func (self *threadDrops) nextCleanup(ctx context.Context) time.Time {
	var next time.Time
	err := self.reconcile(ctx)
	if (err == nil || errors.Is(err, errThreadContainerUnreachable)) && self.waiting != nil {
		// one enclave out of reach holds up no other's
		err = errors.Join(err, self.waiting(ctx))
	}
	if err := errors.Join(err, self.cleanup(ctx)); err != nil {
		next = self.clock.Now().Add(self.settings.FolderInterval)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	list, err := self.journals()
	if err != nil {
		return self.clock.Now().Add(self.settings.FolderInterval)
	}
	for _, j := range list {
		if j.Receipt.UntilMillis == 0 {
			continue
		}
		due := time.UnixMilli(j.Receipt.UntilMillis)
		if !due.After(self.clock.Now()) {
			continue
		}
		if next.IsZero() || due.Before(next) {
			next = due
		}
	}
	return next
}
