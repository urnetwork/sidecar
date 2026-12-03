//go:build !ios_extension && !sidecar_http

// A bridge for record_reader_search_revision_test.go: a log's search revision, and a search view opened on the log as
// the member search's scan opens one (viewSynced; QD-1718).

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

// A search view of logId opened as viewSynced opens one: nil for a log this reader has not read, ctx's error where
// ctx ends first.
func (self *RecordReader) ViewSyncedForTest(ctx context.Context, logId Id) (*RecordSearchViewForTest, error) {
	var seen *RecordSearchViewForTest
	err := self.viewSynced(ctx, logId, func(log *recordReadLog) {
		if log != nil {
			seen = &RecordSearchViewForTest{Complete: log.complete, Revision: log.searchRevision, EntryCount: len(log.ordered)}
		}
	})
	return seen, err
}
