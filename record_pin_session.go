// A native Sidecar can keep a private copy of a reader's pins in sealed scratch.
// The Sidecar owns all these copies until logout or final shutdown. The public
// constructors, directory clients and private merge readers own no such session.
package sidecar

import "context"

// Each index belongs to one reader and one log. The local writer's head in log.pins and the gap bit below answer
// without opening the index. What concerns every writer reads its rows (viewPinned).
type recordPinIndex struct {
	rows        *Blob
	streams     int64
	retainedGap bool
}

// Only the holder of a log's sync lock touches its scratch, a sync or a view of what one read. That lock serializes
// every access and replacement. Host teardown separately excludes local I/O by all aliases.
type recordPinSession interface {
	check() error
	enter() error
	leave()
	load(ctx context.Context, reader *RecordReader, auth RecordAuthView, log *recordReadLog) error
	version(index *recordPinIndex, stream Id) (uint64, error)
	heads(ctx context.Context, index *recordPinIndex, writerIds map[Id]bool) (map[Id]RecordChainHead, error)
	head(index *recordPinIndex, writer Id) (RecordChainHead, error)
	whole(ctx context.Context, index *recordPinIndex) (*recordPins, error)
	pin(ctx context.Context, reader *RecordReader, log *recordReadLog) error
	replace(ctx context.Context, reader *RecordReader, log *recordReadLog, pins *recordPins) error
	close() error
}

// The actual enrollment pointer distinguishes two enrollments in the same
// network. The Sidecar replaces it and never modifies the pointed-to id.
func (self *Sidecar) recordEnrollment() *Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.ctx != nil && self.ctx.Err() != nil {
		return nil
	}
	return self.networkId
}

// Called after admission has stopped. Both shutdown and logout can reach this
// point, and both must join the release. No records lock spans the wait.
func (self *Sidecar) closeRecordPinSession() {
	session := func() recordPinSession {
		self.records.stateLock.Lock()
		defer self.records.stateLock.Unlock()
		return self.records.pinSession
	}()
	self.retireRecordPinSession(session)
}

// A failed or replaced follower retires only its own reservation. Close
// outside the cache lock, then clear only a matching session.
func (self *Sidecar) retireRecordPinSession(session recordPinSession) {
	if session == nil {
		return
	}
	err := session.close()
	removed := func() bool {
		self.records.stateLock.Lock()
		defer self.records.stateLock.Unlock()
		if self.records.pinSession != session {
			return false
		}
		self.records.pinSession = nil
		self.records.record = nil
		return true
	}()
	if removed && err != nil {
		self.log.Warningf("[record]pin scratch cleanup deferred to startup: %s", err)
	}
}

// A warm page failure ends the operation. Only a successfully searched
// generation can answer that a stream has no pin.
func (self *RecordReader) pinnedVersion(log *recordReadLog, stream Id) (uint64, error) {
	if log.pinIndex != nil {
		return self.pinSession.version(log.pinIndex, stream)
	}
	return log.pins.streamVersions[stream], nil
}

// The pinned head of any writer of log, zero where none is pinned. Beside an index, log.pins holds only this device's
// own. The caller holds the log's sync lock.
func (self *RecordReader) pinnedHead(log *recordReadLog, writer Id) (RecordChainHead, error) {
	if log.pinIndex != nil {
		return self.pinSession.head(log.pinIndex, writer)
	}
	return log.pins.writerHeads[writer], nil
}

// Runs view on logId as viewSynced does, with every pin of the log: beside an index, log.pins holds only this
// device's own head, and the rows hold every writer's. They are read before the state lock is taken, and only for
// this view. pins is nil for a log this reader never read, or one with no pins yet.
func (self *RecordReader) viewPinned(ctx context.Context, logId Id, view func(log *recordReadLog, pins *recordPins)) error {
	log, err := self.lockViewed(ctx, logId, nil)
	if err != nil {
		return err
	}
	if log == nil {
		view(nil, nil)
		return nil
	}
	defer log.syncLock.Unlock()
	return self.viewPinnedWithLock(ctx, log, view)
}

// Syncs logId and runs view on what that very sync read, as viewPinned does. A caller that syncs and then views leaves
// a moment in between, in which another's sync can begin and be cut off by its own context: the log then reads as one
// with entries unread, and what only a whole vault proves is refused though nothing in the vault is amiss.
func (self *RecordReader) syncPinned(ctx context.Context, logId Id, view func(log *recordReadLog, pins *recordPins)) error {
	return self.syncLogThen(ctx, logId, nil, func(log *recordReadLog) error {
		return self.viewPinnedWithLock(ctx, log, view)
	})
}

// viewPinned of a log whose sync lock the caller holds.
func (self *RecordReader) viewPinnedWithLock(ctx context.Context, log *recordReadLog, view func(log *recordReadLog, pins *recordPins)) error {
	pins := log.pins
	if log.pinIndex != nil {
		var err error
		if pins, err = self.pinSession.whole(ctx, log.pinIndex); err != nil {
			return err
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	view(log, pins)
	return nil
}
