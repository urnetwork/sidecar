//go:build !sidecar_http && !ios_extension

// The changes the store didn't take (evs_queue.go's ended row; DESIGN.md §11.11's queue row; owner decision 1458): a
// change made while the store's holder was away was accepted here, and later the holder can still refuse it, or hold a
// newer version of the file. What the person wrote then stays on this device, content and all, until the person
// decides: over restarts, however long. Nothing here ends by itself.
//
//	list     QueueKept: each with its file, when and on which device it was written, and why it wasn't saved
//	save     QueueKeptContent: its content, checked whole before a byte goes out; a message to send without what the
//	         outbox keeps before it, a message left in a mailbox without its trailer. It stays on the list
//	again    QueueKeptRetry: the change waits in the queue again, last, or goes to the store at once where no other
//	         device holds the store any more. It never writes over a newer version: a refused change goes on the
//	         version it was made on, one made on no known version only creates its file, and what met a newer version, or
//	         has one waiting here, is saved beside it, under a name that says when and on which device it was written
//	discard  QueueKeptDiscard: its content leaves this device for good. Its outcome stays for a lookup as any other's
//
// A sign-out and the loss of the network take what is kept here with everything else this device holds.
//
// Safe for concurrent use as the queue is.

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
	"unicode"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
)

// What a kept change is of.
type EvsQueueKeptKind string

const (
	// A file, written or removed.
	EvsQueueKeptFile EvsQueueKeptKind = "file"
	// A message to send.
	EvsQueueKeptMail EvsQueueKeptKind = "mail"
	// Something left in another's space, a message among them.
	EvsQueueKeptDeposit EvsQueueKeptKind = "deposit"
)

// Why a change wasn't saved, which an app says in one line of its own.
type EvsQueueReason string

const (
	// The file has a newer version at the store.
	EvsQueueReasonNewer EvsQueueReason = "newer_version"
	// An earlier change of the same file wasn't saved, and this one was made on it.
	EvsQueueReasonBase EvsQueueReason = "earlier_change"
	// The person or this device may no longer write there.
	EvsQueueReasonAccess EvsQueueReason = "no_access"
	// The place it was written to is gone.
	EvsQueueReasonGone EvsQueueReason = "gone"
	// It was sent, and the store no longer says whether it arrived.
	EvsQueueReasonUncertain EvsQueueReason = "uncertain"
	// Its content can't be read on this device any more: nothing of it is left to save.
	EvsQueueReasonContent EvsQueueReason = "content_lost"
	// The store won't take it as it is.
	EvsQueueReasonRefused EvsQueueReason = "refused"
)

var (
	// A change that is not on the list, or no longer.
	ErrEvsQueueKeptAbsent = errors.New("evs: no such change is kept")
	// A change that has no content to save, or whose content may not leave as a file.
	ErrEvsQueueKeptSave = errors.New("evs: a kept change with nothing to save as a file")
	// A change that can't be tried again: a removal of a file that has a newer version, a newer setting that stands
	// where nothing can stand beside it, or a content that is gone.
	ErrEvsQueueKeptRetry = errors.New("evs: a kept change that can't be tried again")
)

// One change the store didn't take.
type EvsQueueKept struct {
	QueueId Id
	Kind    EvsQueueKeptKind
	State   EvsQueueState
	Reason  EvsQueueReason
	// evs's or the queue's code, for the log and `ur`
	Code    string
	RepoId  Id
	RefName []byte
	// A file's path, never logged (I-13); "" for the other kinds.
	Path string
	// The person removed the file.
	Remove    bool
	ByteCount int64
	// The device it was written on, which is this one, and the agent that wrote it there, nil for the person.
	SidecarId *Id
	AgentId   *Id
	// When it was written, and when the store refused it.
	MadeTime  time.Time
	EndedTime time.Time
	// What the person can do with it, beside discarding it.
	CanSave  bool
	CanRetry bool
	// It has a content, and no copy leaves this device: reading there is recorded at the store (§9.8's receipts), and
	// nothing the store never took can be named in such a record. A try or a discard is what is left.
	SaveRecorded bool
	// A try puts it beside the newer version.
	RetryBeside bool
}

// What a try did.
type EvsQueueKeptRetried struct {
	// Where the file goes, "" for the other kinds.
	Path string
	// That is beside the newer version, under a name of its own.
	Beside bool
	// It waits in the queue; else the store has it.
	Queued bool
}

// Why a change that ended in state with code wasn't saved.
func EvsQueueReasonOf(state EvsQueueState, code string) EvsQueueReason {
	refusal := protocol.EvsRefusalCode(protocol.EvsRefusalCode_value["EVS_REFUSAL_"+code])
	switch {
	case code == EvsQueueCodeBase:
		return EvsQueueReasonBase
	case code == EvsQueueCodeUncertain:
		return EvsQueueReasonUncertain
	case code == EvsQueueCodeContent:
		return EvsQueueReasonContent
	case state == EvsQueueConflict:
		return EvsQueueReasonNewer
	case refusal == protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE:
		return EvsQueueReasonAccess
	case refusal == protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED, refusal == protocol.EvsRefusalCode_EVS_REFUSAL_SHREDDING,
		refusal == protocol.EvsRefusalCode_EVS_REFUSAL_DROPPED:
		return EvsQueueReasonGone
	}
	return EvsQueueReasonRefused
}

// Whether a repo of kind holds files a person names and can put another file beside: not a vault, a mailbox or a
// settings repo. One this device's state no longer holds counts as one of files, whose content must not be stuck here.
func evsQueueFilesKind(kind protocol.RepoKind) bool {
	switch kind {
	case protocol.RepoKind_REPO_KIND_UNSPECIFIED, protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoKind_REPO_KIND_AGENT,
		protocol.RepoKind_REPO_KIND_AGENTS:
		return true
	}
	return false
}

// What the list says of record.
func (self *evsQueue) keptOf(record *evsQueueRecord) *EvsQueueKept {
	kept := &EvsQueueKept{
		QueueId: record.QueueId, Kind: EvsQueueKeptFile, State: record.State, Code: record.Code,
		Reason: EvsQueueReasonOf(record.State, record.Code), RepoId: record.RepoId, RefName: bytes.Clone(record.RefName),
		ByteCount: evsQueueRecordByteCount(record), AgentId: record.AgentId,
		MadeTime: time.UnixMilli(record.MadeMs), EndedTime: time.UnixMilli(record.EndedMs),
	}
	if identity := self.client.args.Identity(); identity != nil {
		sidecarId := identity.SidecarId
		kept.SidecarId = &sidecarId
	}
	readable := record.Code != EvsQueueCodeContent
	recorded := self.readsRecorded(record)
	switch {
	case record.Kind == EvsQueueKindDeposit:
		kept.Kind = EvsQueueKeptDeposit
		kept.CanSave, kept.CanRetry = readable, readable
	case record.Outbox:
		kept.Kind = EvsQueueKeptMail
		kept.CanSave = readable && !recorded && record.outboxEntry() != nil
		kept.SaveRecorded = readable && recorded && record.outboxEntry() != nil
		kept.CanRetry = readable
	case 0 < len(record.Writes):
		write := record.Writes[0]
		files := evsQueueFilesKind(self.repoKind(record.RepoId))
		kept.Path, kept.Remove = write.writtenPath(), write.Remove
		kept.CanSave = readable && !recorded && !write.Remove && files
		kept.SaveRecorded = readable && recorded && !write.Remove && files
		kept.RetryBeside = readable && !write.Remove && files && record.State == EvsQueueConflict
		kept.CanRetry = readable && (record.State == EvsQueueRefused || kept.RetryBeside)
	}
	return kept
}

// Whether a read of record's file is recorded with a receipt first, which no change the store never took can have: so
// taken too while this device has no state to tell by, and not where its state holds no such repo any more.
func (self *evsQueue) readsRecorded(record *evsQueueRecord) bool {
	if record.Kind != EvsQueueKindFile {
		return false
	}
	state, err := self.client.verifier.config()
	if err != nil {
		return true
	}
	if state.Repo(record.RepoId) == nil {
		return false
	}
	needs, err := self.client.needsReceipt(record.RepoId)
	return needs || err != nil
}

// An outbox change's write of the message to send, nil where it has none.
func (self *evsQueueRecord) outboxEntry() *evsQueueWrite {
	for _, write := range self.Writes {
		if strings.HasPrefix(write.Path, mailOutboxFamily+"/") && write.Content != nil {
			return write
		}
	}
	return nil
}

// The changes the store didn't take, the first made first: see the file header's list row.
func (self *EvsClient) QueueKept() ([]*EvsQueueKept, error) {
	queue := self.writeQueue()
	queue.lock.Lock()
	defer queue.lock.Unlock()
	if err := queue.loadWithLock(); err != nil {
		return nil, err
	}
	if queue.keptCount.Load() == 0 {
		return nil, nil
	}
	store, err := queue.store()
	if err != nil {
		return nil, err
	}
	entries, err := store.List(evsQueueEndedPrefix)
	if err != nil {
		return nil, err
	}
	records := []*evsQueueRecord{}
	for _, entry := range entries {
		record, err := queue.readRecord(store, entry.Name)
		if err != nil {
			return nil, err
		}
		if record.Kept {
			records = append(records, record)
		}
	}
	// the ended names sort by queue_id: the seq is the order made
	slices.SortFunc(records, func(a *evsQueueRecord, b *evsQueueRecord) int {
		return cmp.Compare(a.Seq, b.Seq)
	})
	kept := make([]*EvsQueueKept, len(records))
	for i, record := range records {
		kept[i] = queue.keptOf(record)
	}
	return kept, nil
}

// The kept change queueId, ErrEvsQueueKeptAbsent where none is; the caller holds the queue's lock.
func (self *evsQueue) keptWithLock(queueId Id) (SidecarStore, *evsQueueRecord, error) {
	if err := self.loadWithLock(); err != nil {
		return nil, nil, err
	}
	store, err := self.store()
	if err != nil {
		return nil, nil, err
	}
	record, err := self.readRecord(store, evsQueueEndedName(queueId))
	if errors.Is(err, ErrSidecarStoreAbsent) || err == nil && !record.Kept {
		return nil, nil, ErrEvsQueueKeptAbsent
	}
	return store, record, err
}

// Writes a kept change's content to out: see the file header's save row. What refuses a read of the file refuses this.
func (self *EvsClient) QueueKeptContent(ctx context.Context, queueId Id, out io.Writer) (int64, error) {
	queue := self.writeQueue()
	content, start, byteCount, err := func() (*Blob, int64, int64, error) {
		queue.lock.Lock()
		defer queue.lock.Unlock()
		_, record, err := queue.keptWithLock(queueId)
		if err != nil {
			return nil, 0, 0, err
		}
		if !queue.keptOf(record).CanSave {
			return nil, 0, 0, ErrEvsQueueKeptSave
		}
		repo := self.Repo(record.RepoId)
		held := record.Body
		if record.Kind == EvsQueueKindFile {
			write := record.Writes[0]
			if record.Outbox {
				write = record.outboxEntry()
			}
			if err := repo.checkThreadArchive(ctx, write.Path); err != nil {
				return nil, 0, 0, err
			}
			if err := repo.checkMailVaultPath(ctx, write.Path); err != nil {
				return nil, 0, 0, err
			}
			held = write.Content
		}
		if held == nil {
			return nil, 0, 0, ErrEvsQueueKeptSave
		}
		blob, err := queue.contentBlob(record.RepoId, queueId, held, self.newBlobBudget())
		if err != nil {
			return nil, 0, 0, err
		}
		switch {
		case record.Outbox:
			start, err := mailOutboxMessageOffset(blob)
			if err != nil {
				blob.Close()
				return nil, 0, 0, err
			}
			return blob, start, blob.Size() - start, nil
		case record.Kind == EvsQueueKindDeposit:
			// a message left in a mailbox ends with its trailer; anything else goes out as it is
			messageByteCount, _, err := mailOpenDeposit(blob, blob.Size(), DefaultMailIngestSettings().TrailerMaxByteCount)
			if err == nil {
				return blob, 0, messageByteCount, nil
			}
		}
		return blob, 0, blob.Size(), nil
	}()
	if err != nil {
		return 0, err
	}
	defer content.Close()
	return io.Copy(out, io.NewSectionReader(content, start, byteCount))
}

// Tries a kept change again: see the file header's again row. deviceName is this device's name as the network shows it,
// for the name of a file that goes beside a newer version; "" leaves it out. On an error the change stays as it was.
func (self *EvsClient) QueueKeptRetry(ctx context.Context, queueId Id, deviceName string) (*EvsQueueKeptRetried, error) {
	queue := self.writeQueue()
	ctx, endpoint := self.http.withQueueEndpoint(ctx)
	if _, remote := self.cacheHolderOf(endpoint); !remote {
		return queue.retryAtStore(ctx, queueId, deviceName)
	}
	source, err := self.queueSource(endpoint)
	if err != nil {
		return nil, err
	}
	retried, err := func() (*EvsQueueKeptRetried, error) {
		queue.lock.Lock()
		defer queue.lock.Unlock()
		store, record, err := queue.keptWithLock(queueId)
		if err != nil {
			return nil, err
		}
		next, retried, err := queue.retryOfWithLock(store, record, &source, deviceName)
		if err != nil {
			return nil, err
		}
		next.Seq, _ = queue.nextWithLock()
		next.Source, next.HolderId, next.Holder = &source, nil, ""
		queue.noteHolderWithLock(next, nil)
		if _, err := queue.publishWithLock(store, next, nil); err != nil {
			return nil, err
		}
		queue.uncountKeptWithLock(record)
		if err := store.Remove(evsQueueEndedName(queueId)); err != nil {
			// the try stands: a load takes the old outcome away
			queue.loaded = false
			self.log.Warningf("[evs]the write queue's old outcome of change %s: %v", queueId, err)
		}
		retried.Queued = true
		return retried, nil
	}()
	if err != nil {
		return nil, err
	}
	queue.wakeDelivery()
	queue.changed()
	return retried, nil
}

// The waiting change that a try of record makes, under the same queue_id so that what was made on it still names it,
// for the store source names, nil for the store this device itself reaches. The caller holds the queue's lock.
func (self *evsQueue) retryOfWithLock(
	store SidecarStore, record *evsQueueRecord, source *evsCacheStoreRef, deviceName string,
) (*evsQueueRecord, *EvsQueueKeptRetried, error) {
	kept := self.keptOf(record)
	if !kept.CanRetry {
		return nil, nil, ErrEvsQueueKeptRetry
	}
	next := *record
	next.State, next.Code, next.EndedMs, next.Kept, next.Failures = EvsQueueWaiting, "", 0, false, 0
	retried := &EvsQueueKeptRetried{}
	if kept.Kind != EvsQueueKeptFile {
		return &next, retried, nil
	}
	write := *record.Writes[0]
	retried.Path, retried.Beside = write.Path, write.BesideOf != ""
	next.Writes = []*evsQueueWrite{&write}
	beside := record.State == EvsQueueConflict
	if source != nil {
		note, err := self.pathNote(store, self.pathName(source, record.RepoId, record.RefName, write.Path))
		if err != nil {
			return nil, nil, err
		}
		if note.QueueId != nil {
			// a newer change of the file waits here
			beside = true
		}
	}
	if beside && write.After != nil && record.Code == EvsQueueCodeBase {
		// the change it was made on may have landed since, by a try of its own
		version, landed, err := self.landedVersionWithLock(store, record, *write.After, write.Path)
		if err != nil {
			return nil, nil, err
		}
		if landed {
			write.After, write.IfVersion = nil, &version
			return &next, retried, nil
		}
	}
	switch {
	case beside && (write.Remove || !evsQueueFilesKind(self.repoKind(record.RepoId))):
		return nil, nil, ErrEvsQueueKeptRetry
	case beside:
		next.Besides += 1
		write.BesideOf = write.writtenPath()
		write.Path = evsQueueBesidePath(write.BesideOf, time.UnixMilli(record.MadeMs), deviceName, next.Besides)
		write.IfVersion, write.IfBaseVersion, write.After = new(uint64), nil, nil
		retried.Path, retried.Beside = write.Path, true
	case write.IfVersion == nil && write.IfBaseVersion == nil && write.After == nil:
		// made on no known version: whatever stands there by now is newer
		write.IfVersion = new(uint64)
	}
	return &next, retried, nil
}

// The longest name a file system takes, in bytes, and what a device's name may take of it.
const (
	evsQueueBesideNameMaxByteCount   = 255
	evsQueueBesideDeviceMaxByteCount = 60
)

// Where a file that met a newer version goes: beside it, its name saying when and on which device it was written, as
// "Notes (2026-12-26 14.05, Kitchen iMac).md". No word of any language is in it, so it reads the same on every device.
// The number counts the tries past the first, whose name was taken.
func evsQueueBesidePath(name string, made time.Time, deviceName string, number int) string {
	directory, base := path.Split(name)
	extension := path.Ext(base)
	stem := strings.TrimSuffix(base, extension)
	if stem == "" {
		// a name that begins with its only dot has no extension
		stem, extension = base, ""
	}
	mark := made.Local().Format("2006-01-02 15.04")
	device := strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || strings.ContainsRune(`/\:*?"<>|`, r) {
			return ' '
		}
		return r
	}, deviceName))
	if device = strings.TrimSpace(evsQueueShortened(device, evsQueueBesideDeviceMaxByteCount)); device != "" {
		mark += ", " + device
	}
	if 1 < number {
		mark += fmt.Sprintf(", %d", number)
	}
	mark = " (" + mark + ")"
	if evsQueueBesideNameMaxByteCount/2 < len(extension) {
		stem, extension = stem+extension, ""
	}
	return directory + evsQueueShortened(stem, evsQueueBesideNameMaxByteCount-len(mark)-len(extension)) + mark + extension
}

// text's first bytes, at most maxByteCount, ending at a whole character.
func evsQueueShortened(text string, maxByteCount int) string {
	if len(text) <= maxByteCount {
		return text
	}
	end := maxByteCount
	for 0 < end && !utf8.RuneStart(text[end]) {
		end -= 1
	}
	return text[:end]
}

// A try where this device reaches the store itself: written there at once, and off the list once the store has it.
func (self *evsQueue) retryAtStore(ctx context.Context, queueId Id, deviceName string) (*EvsQueueKeptRetried, error) {
	client := self.client
	var next *evsQueueRecord
	var retried *EvsQueueKeptRetried
	content, err := func() (*Blob, error) {
		self.lock.Lock()
		defer self.lock.Unlock()
		store, record, err := self.keptWithLock(queueId)
		if err != nil {
			return nil, err
		}
		if record.Outbox {
			// its send was planned for the store of then, and MAIL sends for this one from its own copy
			return nil, ErrEvsQueueKeptRetry
		}
		if next, retried, err = self.retryOfWithLock(store, record, nil, deviceName); err != nil {
			return nil, err
		}
		held := next.Body
		if next.Kind == EvsQueueKindFile {
			held = next.Writes[0].Content
		}
		if held == nil {
			return nil, nil
		}
		return self.contentBlob(record.RepoId, queueId, held, client.newBlobBudget())
	}()
	if err != nil {
		return nil, err
	}
	if content != nil {
		defer content.Close()
	}
	repo := client.Repo(next.RepoId)
	if next.Kind == EvsQueueKindDeposit {
		reader := NewBlobReader(content)
		defer reader.Close()
		if _, err := repo.Deposit(ctx, &EvsDepositArgs{Body: reader, Size: content.Size()}); err != nil {
			return nil, err
		}
		return retried, self.dropKept(queueId)
	}
	write := next.Writes[0]
	pathWrite := &EvsPathWrite{
		Path: write.Path, Mode: write.Mode, Remove: write.Remove, ForceCheckpoint: write.ForceCheckpoint,
		IfVersion: write.IfVersion, IfBaseVersion: write.IfBaseVersion,
	}
	if write.After != nil {
		// a change of a store this device no longer waits for: only a new file is sure to write over nothing
		pathWrite.IfVersion, pathWrite.IfBaseVersion = new(uint64), nil
	}
	if !write.Remove {
		pathWrite.Options, pathWrite.Content = &EvsWriteOptions{Versioning: write.Versioning}, content
	}
	_, err = repo.WritePaths(ctx, &EvsWritePathsArgs{
		RefName: next.RefName, Writes: []*EvsPathWrite{pathWrite}, AgentId: next.AgentId, Tainted: next.Tainted, LimitedUse: next.LimitedUse,
	})
	if evsQueueConflictOf(err) {
		// the next try goes beside what stands there
		return nil, errors.Join(err, self.keptConflicts(queueId, next.Besides))
	}
	if err != nil {
		return nil, err
	}
	return retried, self.dropKept(queueId)
}

// Notes that a kept change met a newer version when it was tried, so that the next try goes beside it.
func (self *evsQueue) keptConflicts(queueId Id, besides int) error {
	self.lock.Lock()
	defer self.lock.Unlock()
	store, record, err := self.keptWithLock(queueId)
	if err != nil {
		return err
	}
	if record.State == EvsQueueRefused {
		self.refused -= 1
		self.conflicts += 1
	}
	record.State, record.Code, record.Besides = EvsQueueConflict, "PATH_CONFLICT", besides
	return self.writeRecord(store, record)
}

// Discards a kept change for good: see the file header's discard row.
func (self *EvsClient) QueueKeptDiscard(queueId Id) error {
	return self.writeQueue().dropKept(queueId)
}

// The version a queued change landed path at, for a change based on it: 0 where it removed the path, as a read
// shows it absent; false where it did not land, or its outcome is no longer kept.
func (self *evsQueue) landedVersion(successor *evsQueueRecord, queueId Id, path string) (uint64, bool, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	store, err := self.store()
	if err != nil {
		return 0, false, err
	}
	return self.landedVersionWithLock(store, successor, queueId, path)
}

// See landedVersion; the caller holds the queue's lock.
func (self *evsQueue) landedVersionWithLock(store SidecarStore, successor *evsQueueRecord, queueId Id, path string) (uint64, bool, error) {
	record, err := self.readRecord(store, evsQueueEndedName(queueId))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return 0, false, nil
	}
	if err != nil || record.State != EvsQueueCommitted || record.Source == nil || successor.Source == nil ||
		*record.Source != *successor.Source || record.RepoId != successor.RepoId ||
		!bytes.Equal(evsQueueRefName(record.RefName), evsQueueRefName(successor.RefName)) || successor.Seq <= record.Seq {
		return 0, false, err
	}
	for i, write := range record.Writes {
		if write.Path != path || len(record.PathVersions) <= i {
			continue
		}
		if write.Remove {
			return 0, true, nil
		}
		return record.PathVersions[i], true, nil
	}
	return 0, false, nil
}

// Takes a kept change off the list and its content out of the cache.
func (self *evsQueue) dropKept(queueId Id) error {
	err := func() error {
		self.lock.Lock()
		defer self.lock.Unlock()
		store, record, err := self.keptWithLock(queueId)
		if err != nil {
			return err
		}
		record.Kept, record.Dropping, record.EndedMs = false, true, self.client.clock.Now().UnixMilli()
		if err := self.writeRecord(store, record); err != nil {
			return err
		}
		self.keptCount.Add(-1)
		if err := self.dropKeptWithLock(store, record); err != nil {
			// it is off the list: a load takes the rest
			self.loaded = false
			return err
		}
		return nil
	}()
	if err != nil && errors.Is(err, ErrEvsQueueKeptAbsent) {
		return err
	}
	self.changed()
	return err
}

// Takes record off the queue's counts as it leaves the list for the queue.
func (self *evsQueue) uncountKeptWithLock(record *evsQueueRecord) {
	self.keptCount.Add(-1)
	switch record.State {
	case EvsQueueConflict:
		self.conflicts -= 1
	case EvsQueueRefused:
		self.refused -= 1
	}
}
