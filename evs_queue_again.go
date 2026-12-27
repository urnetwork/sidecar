//go:build !ios_extension

// What the queue keeps for the person beside files, and sending again what was refused (evs_queue_conflict.go has the
// record, the list and a changed file's two versions; §11.11's queue row; owner decisions 1458 and 1464).
//
//	message   a message to send whose copy the store refused: the outbox's entry, which is one push with the segments of
//	          its outcomes. In a conflict MAIL plans it again itself, from its own copy (mail_send_copy_queue.go), and
//	          nothing is kept. Read without what the outbox puts before it
//	deposit   something left in a space whose writers are others, a message among them, refused, or uncertain: sent, and
//	          whether it arrived can't be told any more, so sending it again can make it arrive twice. Read without a
//	          mailbox's trailer. Not what a device publishes of itself, and publishes again
//	again     what was refused goes once more, and no newer version is ever written over: a file is held to the version it
//	          was made on, or, made on none, to a path with nothing there, and one that meets a newer version becomes a
//	          changed file, with both versions to choose from. A message or a deposit waits again, under its own queue_id,
//	          behind what waits by now; where this device reaches the store itself by now a deposit goes there at once, and
//	          a message can't, since MAIL sends for this store from its own copy
//
// Safe for concurrent use as evs_queue_conflict.go is.

package sidecar

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// Whether a change that ends in a conflict or refused stays, with its content, until the person has decided: see the
// kinds in the file headers. The caller holds the queue's lock.
func (self *evsQueue) keeps(record *evsQueueRecord) bool {
	switch {
	case record.State != EvsQueueConflict && record.State != EvsQueueRefused, record.Settled:
		return false
	case record.Kind == EvsQueueKindDeposit:
		return !self.publishedOfItself(record.RepoId)
	case record.Kind == EvsQueueKindFile && record.Outbox:
		return record.State == EvsQueueRefused
	}
	return evsQueueKeepsFile(self.client.Repo(record.RepoId), record)
}

// Whether what goes to repoId is the devices' own, which they publish again by themselves. False where nothing here tells
// the repo's kind any more.
func (self *evsQueue) publishedOfItself(repoId Id) bool {
	kind, err := self.client.Repo(repoId).repoKind()
	if err != nil {
		return false
	}
	switch kind {
	case protocol.RepoKind_REPO_KIND_LISTENERS, protocol.RepoKind_REPO_KIND_RECORD, protocol.RepoKind_REPO_KIND_TEAM_RECORD,
		protocol.RepoKind_REPO_KIND_CONFIG, protocol.RepoKind_REPO_KIND_DIRECTORY:
		return true
	}
	return false
}

// What record's change is of.
func (self *evsQueueRecord) unsettledKind() string {
	switch {
	case self.Kind == EvsQueueKindDeposit:
		return EvsUnsettledKindDeposit
	case self.Outbox:
		return EvsUnsettledKindMail
	}
	return EvsUnsettledKindFile
}

// The change a kept file's was made on, nil for none and for what is no file.
func (self *evsQueueRecord) basedOn() *Id {
	if self.unsettledKind() != EvsUnsettledKindFile || len(self.Writes) == 0 {
		return nil
	}
	return self.Writes[0].After
}

// What the person wrote, nil for a removal, and for an outbox change without a message.
func (self *evsQueueRecord) written() *evsQueueContent {
	switch self.unsettledKind() {
	case EvsUnsettledKindDeposit:
		return self.Body
	case EvsUnsettledKindMail:
		for _, write := range self.Writes {
			if strings.HasPrefix(write.Path, mailOutboxFamily+"/") && write.Content != nil {
				return write.Content
			}
		}
		return nil
	}
	return self.Writes[0].Content
}

// Whether reading what record wrote is recorded in the store first (§9.8), which what the store never took can't be: so
// too while this device has no state to tell by, and not where its state holds no such repo any more, since a content must
// not be stuck here for good. People's files need no such record.
func (self *EvsClient) readsRecorded(record *evsQueueRecord) bool {
	if record.PeoplesRepo || record.Kind != EvsQueueKindFile {
		return false
	}
	state, err := self.verifier.config()
	if err != nil {
		return true
	}
	if state.Repo(record.RepoId) == nil {
		return false
	}
	needs, err := self.needsReceipt(record.RepoId)
	return needs || err != nil
}

// The part of blob, a kept change's content, that the person wrote.
func (self *evsQueueRecord) writtenSection(blob *Blob) (*io.SectionReader, error) {
	start, end := int64(0), blob.Size()
	switch self.unsettledKind() {
	case EvsUnsettledKindMail:
		// an outbox entry: its signed envelope's length, the envelope, the message
		length := [mailOutboxLengthByteCount]byte{}
		if read, err := blob.ReadAt(length[:], 0); read != len(length) {
			return nil, fmt.Errorf("%w: an outbox entry of %d bytes: %w", ErrEvsQueueContent, blob.Size(), err)
		}
		start = mailOutboxLengthByteCount + int64(binary.BigEndian.Uint32(length[:]))
		if end < start {
			return nil, fmt.Errorf("%w: an outbox entry of %d bytes", ErrEvsQueueContent, blob.Size())
		}
	case EvsUnsettledKindDeposit:
		// anything but a message left in a mailbox goes out as it is
		if messageByteCount, _, err := mailOpenDeposit(blob, blob.Size(), DefaultMailIngestSettings().TrailerMaxByteCount); err == nil {
			end = messageByteCount
		}
	}
	return io.NewSectionReader(blob, start, end-start), nil
}

// Whether what was refused can go once more: see the file header's again row.
func (self *EvsClient) sendsAgain(record *evsQueueRecord) bool {
	if record.unsettledKind() != EvsUnsettledKindMail {
		return true
	}
	_, remote := self.cacheHolderOf(self.http.currentEndpoint())
	return remote
}

// Writes a refused file again. One that meets a newer version is a changed file from here on (ErrEvsUnsettledMoved).
func (self *EvsClient) sendFileAgain(ctx context.Context, record *evsQueueRecord) (*EvsSettledChange, error) {
	base, err := self.writeQueue().firstBase(record)
	if err != nil {
		return nil, err
	}
	if base == 0 {
		// made where nothing stood: a removed file's path is free too, and evs names it by the removal
		if theirs, err := self.unsettledTheirs(ctx, record); err == nil && theirs.Removed {
			base = theirs.Version
		}
	}
	settled, err := self.writeUnsettled(ctx, record, record.Writes[0].Path, base)
	if errors.Is(err, ErrEvsUnsettledMoved) {
		return nil, errors.Join(err, self.writeQueue().becomeChanged(record.QueueId))
	}
	return settled, err
}

// The version that a kept change was made on, or the first of those it was based on: 0 for none, and for one that isn't
// kept any more.
func (self *evsQueue) firstBase(record *evsQueueRecord) (uint64, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return 0, err
	}
	store, err := self.store()
	if err != nil {
		return 0, err
	}
	for {
		write := record.Writes[0]
		switch {
		case write.IfVersion != nil:
			return *write.IfVersion, nil
		case write.IfBaseVersion != nil:
			return *write.IfBaseVersion, nil
		case write.After == nil:
			return 0, nil
		}
		if _, kept := self.unsettled[*write.After]; !kept {
			return 0, nil
		}
		if record, err = self.readRecord(store, evsQueueEndedName(*write.After)); err != nil {
			return 0, err
		}
	}
}

// Notes that a refused file met a newer version as it was sent again.
func (self *evsQueue) becomeChanged(queueId Id) error {
	err := func() error {
		self.lock.Lock()
		defer self.lock.Unlock()
		store, record, err := self.unsettledWithLock(queueId)
		if err != nil {
			return err
		}
		if record.State == EvsQueueRefused {
			self.refused -= 1
			self.conflicts += 1
		}
		record.State, record.Code, record.BaseRefused = EvsQueueConflict, evsQueueCodePathConflict, ""
		self.dropRefusalWithLock(record.QueueId)
		return self.writeRecord(store, record)
	}()
	if err == nil {
		self.changed()
	}
	return err
}

// The kept record of queueId, ErrEvsUnsettledGone where the person has none to decide on. The caller holds the queue's lock.
func (self *evsQueue) unsettledWithLock(queueId Id) (SidecarStore, *evsQueueRecord, error) {
	if err := self.loadWithLock(); err != nil {
		return nil, nil, err
	}
	if _, kept := self.unsettled[queueId]; !kept {
		return nil, nil, ErrEvsUnsettledGone
	}
	store, err := self.store()
	if err != nil {
		return nil, nil, err
	}
	record, err := self.readRecord(store, evsQueueEndedName(queueId))
	return store, record, err
}

// Sends a refused message or deposit again: it waits in the queue once more, or a deposit goes to the store that this
// device reaches itself.
func (self *EvsClient) sendAgain(ctx context.Context, record *evsQueueRecord) (*EvsSettledChange, error) {
	queue := self.writeQueue()
	ctx, endpoint := self.http.withQueueEndpoint(ctx)
	if _, remote := self.cacheHolderOf(endpoint); remote {
		source, err := self.queueSource(endpoint)
		if err != nil {
			return nil, err
		}
		queued, err := queue.requeue(record.QueueId, source)
		if err != nil {
			return nil, err
		}
		return &EvsSettledChange{Queued: queued}, nil
	}
	if record.Kind != EvsQueueKindDeposit {
		return nil, ErrEvsUnsettledChoice
	}
	if record.Body == nil {
		return nil, ErrEvsQueueContent
	}
	blob, err := queue.contentBlob(record.RepoId, record.QueueId, record.Body, self.newBlobBudget())
	if err != nil {
		return nil, err
	}
	defer blob.Close()
	if _, err := self.Repo(record.RepoId).Deposit(ctx, &EvsDepositArgs{Body: blob.Reader(), Size: blob.Size()}); err != nil {
		return nil, err
	}
	return &EvsSettledChange{}, queue.settle(record.QueueId, true)
}

// Puts a kept change back among those that wait for the store of source, the last of them and with its own queue_id, so
// that what follows its outcome still finds it.
func (self *evsQueue) requeue(queueId Id, source evsCacheStoreRef) (*EvsQueued, error) {
	queued, err := func() (*EvsQueued, error) {
		self.lock.Lock()
		defer self.lock.Unlock()
		store, record, err := self.unsettledWithLock(queueId)
		if err != nil {
			return nil, err
		}
		record.State, record.Code, record.EndedMs, record.Kept, record.Failures = EvsQueueWaiting, "", 0, false, 0
		record.SavedPaths = nil
		record.Seq, _ = self.nextWithLock()
		record.Source, record.HolderId, record.Holder = &source, nil, ""
		self.noteHolderWithLock(record, nil)
		queued, err := self.publishWithLock(store, record, nil)
		if err != nil {
			return nil, err
		}
		delete(self.unsettled, queueId)
		self.dropRefusalWithLock(queueId)
		self.countUnsettledWithLock()
		self.refused -= 1
		if err := store.Remove(evsQueueEndedName(queueId)); err != nil {
			// it waits: the next load takes its old outcome away
			self.loaded = false
			self.client.log.Warningf("[evs]the write queue's old outcome of change %s: %v", queueId, err)
		}
		return queued, nil
	}()
	if err != nil {
		return nil, err
	}
	self.wakeDelivery()
	self.changed()
	return queued, nil
}
