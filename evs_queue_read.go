//go:build !ios_extension

// Reads of a path with a change in the write queue (evs_queue.go; §11.11's queue row, D-MCP-36's device half): the
// path's newest version as this device made it, `queued:<id>`, before the holder has it.
//
//	ReadQueued     the path's newest queued change where one waits: its content from the cache, checked whole against
//	               what was kept before a byte goes out, EvsFileInfo.Queued naming the change and the queue's count, Size and Mode
//	               the change's; a queued removal answers ErrEvsPathAbsent, as a read of the removed path will; where
//	               none waits, ReadHead's answer, Queued nil
//	QueuedVersion  the path's newest queued change alone, false where none waits: what a listing shows beside the
//	               holder's version, and what a write names to be based on it (`queued:<id>`, EvsWriteArgs.IfQueued)
//
// A queued change has no verified push. EvsFileInfo's version fields stay zero, and a read asking for provenance
// carries only the queued write's limited-use mark when set. The caller shows `queued:<id>` (EvsQueuedBase) as the
// version. On every leg but the ios_extension legs, as evs_queue.go.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
)

// The path's newest queued change: see the file header. false where none waits, and on a client that queues nothing.
func (self *EvsRepo) QueuedVersion(refName []byte, path string) (*EvsQueued, bool, error) {
	if err := self.checkThreadArchive(context.Background(), path); err != nil {
		return nil, false, err
	}
	record, count, err := self.queuedRecord(refName, path)
	if err != nil || record == nil {
		return nil, false, err
	}
	return &EvsQueued{QueueId: record.QueueId, Count: count}, true, nil
}

// The path's newest queued change's record and the queue's count, nil where none waits.
func (self *EvsRepo) queuedRecord(refName []byte, path string) (*evsQueueRecord, int, error) {
	queue := self.client.queueWhereHeld()
	if queue == nil {
		return nil, 0, nil
	}
	queue.lock.Lock()
	defer queue.lock.Unlock()
	return self.queuedRecordWithLock(queue, refName, path)
}

// The newest queued change of path in refName for the store the client reaches now, with the count of changes
// waiting, nil where none waits for that store; the caller holds the queue's lock.
func (self *EvsRepo) queuedRecordWithLock(queue *evsQueue, refName []byte, path string) (*evsQueueRecord, int, error) {
	source, sourceErr := self.client.queueSource(self.client.http.currentEndpoint())
	if sourceErr != nil {
		return nil, 0, nil
	}
	if err := queue.loadWithLock(); err != nil {
		return nil, 0, err
	}
	if queue.key == nil || queue.waitingCount.Load() == 0 {
		return nil, 0, nil
	}
	store, err := queue.store()
	if err != nil {
		return nil, 0, err
	}
	if refName == nil {
		refName = EvsMainRefName
	}
	note, err := queue.pathNote(store, queue.pathName(&source, self.repoId, refName, path))
	if err != nil || note.QueueId == nil {
		return nil, 0, err
	}
	record, err := queue.readRecord(store, evsQueueWaitingName(note.Seq))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		// delivered meanwhile: the holder's version is the newest
		return nil, 0, nil
	}
	if err != nil || record.QueueId != *note.QueueId {
		return nil, 0, err
	}
	if queue.foreground[record.QueueId] || record.Source == nil || !record.Source.sameStore(source) {
		return nil, 0, nil
	}
	if needs, err := self.client.needsReceipt(self.repoId); err != nil {
		return nil, 0, err
	} else if needs {
		// A local queued change has no committed object IDs to name in a receipt.
		return nil, 0, ErrEvsReceiptGate
	}
	return record, int(queue.waitingCount.Load()), nil
}

// The path's newest version with the write queue's changes over the holder's: see the file header.
func (self *EvsRepo) ReadQueued(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	if args != nil {
		if err := self.checkThreadArchive(ctx, args.Path); err != nil {
			return nil, err
		}
	}
	if args.RefId != nil || args.Version != 0 {
		// a ref by id or a version by number names the holder's history, which no queued change is part of
		return self.ReadHead(ctx, args, out)
	}
	swapped := self.client.http.endpointSwapped()
	info, blob, err := self.queuedContent(ctx, args)
	if err != nil {
		return nil, err
	}
	if blob == nil {
		return self.ReadHead(ctx, args, out)
	}
	defer blob.Close()
	select {
	case <-swapped:
		return self.ReadHead(ctx, args, out)
	default:
	}
	if _, err := io.Copy(out, blob.Reader()); err != nil {
		return nil, err
	}
	return info, nil
}

// Takes a verified snapshot of queued content while delivery cannot remove its chunks.
func (self *EvsRepo) queuedContent(ctx context.Context, args *EvsReadArgs) (*EvsFileInfo, *Blob, error) {
	queue := self.client.queueWhereHeld()
	if queue == nil {
		return nil, nil, nil
	}
	if err := self.checkMailVaultPath(ctx, args.Path); err != nil {
		return nil, nil, err
	}
	if err := self.client.checkNotOut(); err != nil {
		return nil, nil, err
	}
	queue.lock.Lock()
	defer queue.lock.Unlock()
	record, count, err := self.queuedRecordWithLock(queue, args.RefName, args.Path)
	if err != nil || record == nil {
		return nil, nil, err
	}
	var write *evsQueueWrite
	for _, queued := range record.Writes {
		if queued.Path == args.Path {
			write = queued
		}
	}
	if write == nil {
		return nil, nil, fmt.Errorf("%w: a queued change that does not write its path", ErrEvsQueueInvalid)
	}
	info := &EvsFileInfo{Path: args.Path, Mode: write.Mode, Queued: &EvsQueued{QueueId: record.QueueId, Count: count}}
	if write.Remove {
		return nil, nil, fmt.Errorf("%w: removed by queued change %s", ErrEvsPathAbsent, EvsQueuedBase(record.QueueId))
	}
	if write.Content == nil {
		return nil, nil, fmt.Errorf("%w: a queued write with no content", ErrEvsQueueContent)
	}
	if 0 < args.MaxByteCount && args.MaxByteCount < write.Content.Size {
		info.Size = uint64(write.Content.Size)
		return nil, nil, &EvsReadTooLargeError{Info: info, text: fmt.Sprintf("%v: %d bytes queued, past %d", ErrEvsReadTooLarge, write.Content.Size, args.MaxByteCount)}
	}
	// checked whole into a blob before a byte goes out, as an online read releases nothing unchecked
	blob, err := queue.contentBlob(self.repoId, record.QueueId, write.Content, self.client.newBlobBudget())
	if err != nil {
		return nil, nil, err
	}
	info.Size = uint64(write.Content.Size)
	if args.Provenance && record.LimitedUse {
		info.Provenance = &EvsPushProvenance{LimitedUse: true}
	}
	return info, blob, nil
}
