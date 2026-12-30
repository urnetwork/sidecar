package sidecar

import (
	"context"
	"sync"
)

// The logs one check has read from the store since it began. A check that proves one answer by looking at a log many
// times takes the store's word once, at its first look: every later look of it is at least as new as the check, and
// the reader's own rights are still asked at each.
type recordSyncOnce struct {
	stateLock sync.Mutex
	logs      map[*recordReadLog]bool
	ended     bool
}

// Where a context holds its recordSyncOnce.
type recordSyncOnceKey struct{}

// A context whose syncs read each log from the store once until end, which the caller calls when its check is over.
// Only for a check that waits for nobody and writes nothing. One inside another reads for itself again.
func withRecordSyncOnce(ctx context.Context) (once context.Context, end func()) {
	logs := &recordSyncOnce{logs: map[*recordReadLog]bool{}}
	return context.WithValue(ctx, recordSyncOnceKey{}, logs), func() {
		logs.stateLock.Lock()
		defer logs.stateLock.Unlock()
		logs.ended = true
	}
}

// ctx for a step of a check that must see what the store holds now: each of its syncs reads the store again.
func withoutRecordSyncOnce(ctx context.Context) context.Context {
	return context.WithValue(ctx, recordSyncOnceKey{}, (*recordSyncOnce)(nil))
}

// ctx's check, nil outside one.
func recordSyncOnceOf(ctx context.Context) *recordSyncOnce {
	once, _ := ctx.Value(recordSyncOnceKey{}).(*recordSyncOnce)
	return once
}

// Whether the check, still under way, has read log.
func (self *recordSyncOnce) has(log *recordReadLog) bool {
	if self == nil {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return !self.ended && self.logs[log]
}

// The check begins again: its next look at each log reads the store anew.
func (self *recordSyncOnce) again() {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	clear(self.logs)
}

// Tells the check that log was read to its end.
func (self *recordSyncOnce) read(log *recordReadLog) {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.logs[log] = true
}
