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

// withRecordSyncOnce for a check that is also a step of a larger one: inside a check still under way it goes by that
// one's looks, which are as new as the answer it is part of.
func withinRecordSyncOnce(ctx context.Context) (once context.Context, end func()) {
	if recordSyncOnceOf(ctx).stands() {
		return ctx, func() {}
	}
	return withRecordSyncOnce(ctx)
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

// Whether the check is under way.
func (self *recordSyncOnce) stands() bool {
	if self == nil {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return !self.ended
}

// Has the check read log from the store again at its next look, since this device wrote in it after the last.
func (self *recordSyncOnce) forget(log *recordReadLog) {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.logs, log)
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
