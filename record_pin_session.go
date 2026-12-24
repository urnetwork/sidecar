// A native Sidecar can keep a private copy of a reader's pins in sealed scratch.
// The Sidecar owns all these copies until logout or final shutdown. The public
// constructors, directory clients and private merge readers own no such session.
package sidecar

import "context"

// Each index belongs to one reader and one log. Program views use the local
// writer in log.pins and the gap bit below. Neither needs to open the index.
type recordPinIndex struct {
	rows        *Blob
	streams     int64
	retainedGap bool
}

// Only Sync touches scratch. Its per-log lock serializes every access and
// replacement. Host teardown separately excludes local I/O by all aliases.
type recordPinSession interface {
	check() error
	enter() error
	leave()
	load(ctx context.Context, reader *RecordReader, auth RecordAuthView, log *recordReadLog) error
	version(index *recordPinIndex, stream Id) (uint64, error)
	heads(ctx context.Context, index *recordPinIndex, writerIds map[Id]bool) (map[Id]RecordChainHead, error)
	pin(ctx context.Context, reader *RecordReader, log *recordReadLog) error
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
