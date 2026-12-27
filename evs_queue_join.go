//go:build !ios_extension

// Joins to a waiting change (evs_queue.go's join row; QD-1885, D-SMTP-24, §11.11's queue row, owner decision 816): a
// file write that would wait behind a change of the same store, repo and ref goes into that change instead, so the
// holder takes both in one push and nothing it lists sees one without the other. MAIL joins a desktop's or/ records
// to the o/ entry of the send it made while the holder was away (mail_store.go's join row), so no other prover host
// finds the entry at the holder without the desktop's record and sends it a second time.
//
//	when     a change waiting for its store, of the file kind, kept whole (not filling), no attempt of it sent and
//	         none open, not owned by a foreground caller (evs_queue_online.go), and not picked by a delivery round
//	         (evsQueue.pick), whose copy a join would otherwise pass; else the write waits behind it as before. A
//	         joiner that meets the change picked may wait for the round to let it go (pickedWithLock) and look again
//	writes   a path the change writes keeps the change's base (its IfVersion, IfBaseVersion or the change it waits
//	         behind) and takes the joined write's content and mode; a new path joins with the base the write carries.
//	         A removal never joins: a removal of a path the change creates would leave nothing to push
//	content  kept as the change's own is, chunks under its queue_id; a chunk the replaced content shares with the
//	         new stays
//	kill     joining names the joined writes in the record before their content is kept, then the record is written
//	         as joined with the replaced contents named in released, and those leave the cache last. A load meeting
//	         either (settleJoinWithLock) drops their chunks, all but those the change's writes still name, and clears
//	         them: a kill before the joined record is written leaves the change as it was and its caller, who heard
//	         nothing, writes again; one after leaves it joined
//
// Safe for concurrent use as the queue is: the caller holds the queue's lock throughout.

package sidecar

import (
	"fmt"
	"slices"
)

// Whether a join may rewrite target (the file header's when row); the caller holds the queue's lock.
func (self *evsQueue) joinableWithLock(target *evsQueueRecord) bool {
	return target != nil && target.State == EvsQueueWaiting && target.Kind == EvsQueueKindFile && !target.Filling &&
		len(target.Attempts) == 0 && len(target.Joining) == 0 && !self.foreground[target.QueueId] &&
		self.pickedWithLock(target.QueueId) == nil
}

// Joins writes to target, a change joinableWithLock accepts, each write's content read from the source at its index
// in contents (nil for none): target's queue_id, and the queue's count, which the join leaves as it was. The caller
// holds the queue's lock and has loaded the queue and made its key.
func (self *evsQueue) joinWithLock(store SidecarStore, target *evsQueueRecord, writes []*evsQueueWrite, contents []BlobSource) (*EvsQueued, error) {
	if !self.joinableWithLock(target) {
		return nil, fmt.Errorf("%w: a change that takes no join", ErrEvsQueueInvalid)
	}
	if len(writes) == 0 || len(contents) != len(writes) {
		return nil, fmt.Errorf("%w: a join of no writes, or of writes without their contents", ErrEvsQueueInvalid)
	}
	joining := make([]*evsQueueWrite, len(writes))
	for i, write := range writes {
		if write.Remove || contents[i] == nil {
			return nil, fmt.Errorf("%w: a removal joins no change", ErrEvsQueueInvalid)
		}
		joined := *write
		var err error
		if joined.Content, err = self.contentManifest(target.QueueId, contents[i]); err != nil {
			return nil, err
		}
		joining[i] = &joined
	}
	if err := self.checkRoomWithLock(evsQueueRecordByteCount(&evsQueueRecord{Writes: joining})); err != nil {
		return nil, err
	}
	// what a kill leaves to the next load (the file header's kill row)
	staged := *target
	staged.Joining = joining
	if err := self.writeRecord(store, &staged); err != nil {
		self.loaded = false
		return nil, err
	}
	if err := self.killed("join"); err != nil {
		self.loaded = false
		return nil, err
	}
	for i, write := range joining {
		if err := self.keepContentChunks(target.RepoId, target.QueueId, contents[i], write.Content); err != nil {
			self.loaded = false
			return nil, err
		}
	}
	if err := self.killed("joined"); err != nil {
		self.loaded = false
		return nil, err
	}
	joined := *target
	joined.Writes = slices.Clone(target.Writes)
	joined.Released = slices.Clone(target.Released)
	for _, write := range joining {
		index := slices.IndexFunc(joined.Writes, func(standing *evsQueueWrite) bool { return standing.Path == write.Path })
		if index < 0 {
			joined.Writes = append(joined.Writes, write)
			continue
		}
		standing := joined.Writes[index]
		if standing.Content != nil {
			joined.Released = append(joined.Released, standing.Content)
		}
		replaced := *write
		replaced.IfVersion, replaced.IfBaseVersion, replaced.After = standing.IfVersion, standing.IfBaseVersion, standing.After
		replaced.IfPushId = standing.IfPushId
		joined.Writes[index] = &replaced
	}
	if err := self.writeRecord(store, &joined); err != nil {
		self.loaded = false
		return nil, err
	}
	if err := self.indexWithLock(store, &joined); err != nil {
		// the joined record has committed: its indexes are rebuilt at the next load
		self.loaded = false
		self.client.log.Warningf("[evs]the write queue's index of change %s: %v", joined.QueueId, err)
	}
	if err := self.settleJoinWithLock(store, &joined); err != nil {
		// the change stands joined; its released content leaves at the next load or as it ends
		self.loaded = false
		self.client.log.Warningf("[evs]the write queue's released content of change %s: %v", joined.QueueId, err)
	}
	return &EvsQueued{QueueId: target.QueueId, Count: int(self.waitingCount.Load())}, nil
}

// Drops what a join named and left (the file header's kill row): the joining writes' contents and the released ones,
// all but the chunks record's writes still name, then keeps record with neither. Nothing where it names neither.
func (self *evsQueue) settleJoinWithLock(store SidecarStore, record *evsQueueRecord) error {
	if len(record.Joining) == 0 && len(record.Released) == 0 {
		return nil
	}
	kept := map[string]bool{}
	for _, write := range record.Writes {
		if write.Content == nil {
			continue
		}
		for _, segmentId := range write.Content.Chunks {
			kept[evsCacheSegmentName(segmentId)] = true
		}
	}
	dropped := slices.Clone(record.Released)
	for _, write := range record.Joining {
		dropped = append(dropped, write.Content)
	}
	if err := self.dropContents(record.RepoId, dropped, kept); err != nil {
		return err
	}
	record.Joining, record.Released = nil, nil
	return self.writeRecord(store, record)
}
