package sidecar

import (
	"context"
	"sync"
)

// The logs one check has read from the store since it began. A check that proves one answer by looking at a log many
// times takes the store's word once, at its first look: every later look of it is at least as new as the check, and
// the reader's own rights are still asked at each.
//
// A file that a check looks at many times is another matter: each look asks the store for the newest version, so a
// start or a stop during the check is seen, and only the bytes of a version, which never change, are read once.
type recordSyncOnce struct {
	stateLock sync.Mutex
	logs      map[*recordReadLog]bool
	// what the check read of each version of a file, let go when it ends
	files map[recordOnceVersion][]byte
	ended bool
}

// One version of a file, as the push that wrote it.
type recordOnceVersion struct {
	repoId  Id
	path    string
	version uint64
	pushId  Id
}

// Where a context holds its recordSyncOnce.
type recordSyncOnceKey struct{}

// A context whose syncs read each log from the store once until end, which the caller calls when its check is over.
// Only for a check that waits for nobody and writes nothing. One inside another reads for itself again.
func withRecordSyncOnce(ctx context.Context) (once context.Context, end func()) {
	logs := &recordSyncOnce{logs: map[*recordReadLog]bool{}, files: map[recordOnceVersion][]byte{}}
	return context.WithValue(ctx, recordSyncOnceKey{}, logs), func() {
		logs.stateLock.Lock()
		defer logs.stateLock.Unlock()
		logs.ended, logs.files = true, nil
	}
}

// ctx for a step of a check that must see what the store holds now: each of its syncs reads the store again.
func withoutRecordSyncOnce(ctx context.Context) context.Context {
	return context.WithValue(ctx, recordSyncOnceKey{}, (*recordSyncOnce)(nil))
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

// The check begins again: its next look at each log reads the store anew.
func (self *recordSyncOnce) again() {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	clear(self.logs)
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

// Tells the check that log was read to its end.
func (self *recordSyncOnce) read(log *recordReadLog) {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.logs[log] = true
}

// What the check, still under way, read of a file's version; false where it has not read it.
func (self *recordSyncOnce) file(version recordOnceVersion) ([]byte, bool) {
	if self == nil {
		return nil, false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	data, ok := self.files[version]
	return data, ok
}

// Tells the check what a file's version holds, which its caller changes no more.
func (self *recordSyncOnce) readFile(version recordOnceVersion, data []byte) {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.ended {
		self.files[version] = data
	}
}
