//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"slices"
)

// The updates a SupportClient told last, for a watch that polls (support.watch): a listener hears an update only while
// it is added, so an update told between two calls of one watch would reach neither. Each update has a revision, one
// after another from supportFirstRevision, and a call names the one the call before it reached.
type supportToldUpdates struct {
	// the newest update's revision
	revision uint64
	// the newest updates, oldest first, at most SupportSettings.WatchUpdateMaxCount
	updates []*SupportUpdate
	// closed at the next update
	changed chan struct{}
}

// A client's revision before it told anything. 0 is a caller's that begins now.
const supportFirstRevision = 1

// Begins at the first revision, with no update told.
func newSupportToldUpdates() *supportToldUpdates {
	return &supportToldUpdates{revision: supportFirstRevision, changed: make(chan struct{})}
}

// Keeps update as the newest. The caller holds the client's stateLock.
func (self *supportToldUpdates) tellWithLock(update *SupportUpdate, maxCount int) {
	self.revision += 1
	self.updates = append(self.updates, update)
	if maxCount < len(self.updates) {
		self.updates = slices.Delete(self.updates, 0, len(self.updates)-maxCount)
	}
	close(self.changed)
	self.changed = make(chan struct{})
}

// The updates after revision and the newest's revision. The caller holds the client's stateLock.
func (self *supportToldUpdates) afterWithLock(revision uint64) []*SupportUpdate {
	oldest := self.revision - uint64(len(self.updates))
	switch {
	case revision == 0:
		return nil
	case self.revision < revision:
		// another client's, before a restart: all this one told is new to the caller
		revision = oldest
	}
	return slices.Clone(self.updates[max(revision, oldest)-oldest:])
}

// Waits for updates told after revision, on entry alone unless it is "", and answers them with the revision to name in
// the next call: with none once ctx ends or the client closes. Revision 0 begins at now. A caller that stays away past
// SupportSettings.WatchUpdateMaxCount updates misses the oldest, which the conversation still holds.
func (self *SupportClient) WatchUpdates(ctx context.Context, revision uint64, entry string) ([]*SupportUpdate, uint64) {
	return self.watchUpdates(ctx, revision, func(update *SupportUpdate) bool { return entry == "" || update.Entry == entry })
}

// WatchUpdates for an agent: the updates of its own items and messages, as List and Read answer it those alone. One of
// another's or the person's item neither ends the wait nor shows in the answer.
func (self *SupportClient) WatchAgentUpdates(ctx context.Context, revision uint64, entry string, agentName string) ([]*SupportUpdate, uint64) {
	return self.watchUpdates(ctx, revision, func(update *SupportUpdate) bool {
		return (entry == "" || update.Entry == entry) && update.concerns(agentName)
	})
}

// WatchUpdates for the updates hears takes.
func (self *SupportClient) watchUpdates(ctx context.Context, revision uint64, hears func(update *SupportUpdate) bool) ([]*SupportUpdate, uint64) {
	read := func() ([]*SupportUpdate, uint64, <-chan struct{}) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.told.afterWithLock(revision), self.told.revision, self.told.changed
	}
	for {
		updates, newest, changed := read()
		revision = newest
		updates = slices.DeleteFunc(updates, func(update *SupportUpdate) bool { return !hears(update) })
		if 0 < len(updates) {
			return updates, revision
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return nil, revision
		case <-self.ctx.Done():
			return nil, revision
		}
	}
}
