//go:build !ios_extension && !sidecar_http

// A bridge for record_reader_search_revision_test.go: a log's search revision, a search view opened on the log as the
// member search's scan opens one (viewSynced; QD-1718), and the notes a retention pass and an erasure leave on the log.

package sidecar

import "context"

// What a search view saw of a log as it opened.
type RecordSearchViewForTest struct {
	// the last sync read every stream to its head
	Complete   bool
	Revision   uint64
	EntryCount int
}

// The log's search revision, false for a log this reader has not read.
func (self *RecordReader) SearchRevisionForTest(logId Id) (uint64, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log, ok := self.logs[logId]
	if !ok {
		return 0, false
	}
	return log.searchRevision, true
}

// The revision that ends the log's open search views, false for a log this reader has not read.
func (self *RecordReader) SearchViewRevisionForTest(logId Id) (uint64, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log, ok := self.logs[logId]
	if !ok {
		return 0, false
	}
	return log.viewRevision, true
}

// A search view of logId opened as viewSynced opens one: nil for a log this reader has not read, ctx's error where
// ctx ends first.
func (self *RecordReader) ViewSyncedForTest(ctx context.Context, logId Id) (*RecordSearchViewForTest, error) {
	var seen *RecordSearchViewForTest
	err := self.viewSynced(ctx, logId, nil, func(log *recordReadLog) {
		if log != nil {
			seen = &RecordSearchViewForTest{Complete: log.complete, Revision: log.searchRevision, EntryCount: len(log.ordered)}
		}
	})
	return seen, err
}

// Whether a search that has used its wait up, or never had one, opens its views on logId now.
func (self *RecordReader) SearchedPastTheWaitForTest(ctx context.Context, logId Id) bool {
	log, _, _ := (&memberSearchSource{record: &SidecarRecord{reader: self}}).wholeLog(ctx, logId)
	return log != nil
}

// Notes entryIds as the log's archived entries, as a retention pass does.
func (self *RecordReader) SetArchivedForTest(logId Id, entryIds []Id) {
	self.setArchived(logId, entryIds)
}

// Notes entryIds as expired, as a retention erasure does.
func (self *RecordReader) NoteExpiredForTest(logId Id, entryIds []Id) {
	self.noteExpired(logId, entryIds)
}

// Notes entryIds and keys as erased, as an erasure does before evs holds it.
func (self *RecordReader) NoteErasedForTest(logId Id, entryIds []Id, keys []*RecordSlotKey) {
	self.noteErased(logId, entryIds, keys)
}
