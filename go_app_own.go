//go:build !ios_extension && !sidecar_http

// Which pushes a run of a Go app made itself (DESIGN-COMPUTE.md §58.5.1; CO-199; WASM-15), for the mark of its own changes
// in a folder that it follows.
//
//	joined     what a sidecar signed that the run joined with is the run's, since it belongs to the run alone
//	           (go_app_member.go)
//	device     an agent's run writes through its device's storage client, so the signer alone doesn't say it: the person's
//	           other programs, and other runs of the same file, sign alike. The rest of this is about those pushes
//	noted      each push that a write of the run made, by its repo and its version of the main ref, the newest
//	           goAppOwnPushMaxCount of them
//	under way  a push can be heard of before the write that made it has its answer. So one of this device's waits for the
//	           run's writes in that repo that were under way when it was heard of
//	queued     a write that waited for the storage is noted once the device's queue says which push it became

package sidecar

import (
	"context"
	"sync"
)

// Four times as far back as one read of a follower goes (evsFollowPushCount).
const goAppOwnPushMaxCount = 4096

// A push to a repo's main ref.
type goAppPush struct {
	repoId  Id
	version uint64
}

// What a run wrote. The zero value is ready. Safe for concurrent use.
type goAppOwnWrites struct {
	stateLock sync.Mutex
	pushes    map[goAppPush]bool
	// the same, the oldest first
	order []goAppPush
	// the repo of each write that has no answer yet; its channel closes once the answer is noted
	underWay map[chan struct{}]Id
	// the repo of each change that waits in the device's queue
	queued map[Id]Id
}

// Notes that a write begins. The answered function takes what it answered, nil for one that failed.
func (self *goAppOwnWrites) begin(repoId Id) func(result *EvsWriteResult) {
	ended := make(chan struct{})
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.underWay == nil {
		self.pushes, self.underWay, self.queued = map[goAppPush]bool{}, map[chan struct{}]Id{}, map[Id]Id{}
	}
	self.underWay[ended] = repoId
	return func(result *EvsWriteResult) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.underWay, ended)
		switch {
		case result == nil:
		case result.Queued != nil:
			self.queued[result.Queued.QueueId] = repoId
		default:
			self.noteWithLock(goAppPush{repoId: repoId, version: result.Version})
		}
		close(ended)
	}
}

// Keeps a push of the app's own, the oldest going first where there are too many.
func (self *goAppOwnWrites) noteWithLock(push goAppPush) {
	if self.pushes[push] {
		return
	}
	self.pushes[push] = true
	self.order = append(self.order, push)
	if goAppOwnPushMaxCount < len(self.order) {
		delete(self.pushes, self.order[0])
		self.order = self.order[1:]
	}
}

// Whether the app itself made the push.
func (self *goAppOwnWrites) noted(push goAppPush) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.pushes[push]
}

// Whether the run made a push of this device's. look answers a change of the device's queue, nil for one that it doesn't
// keep.
func (self *goAppOwnWrites) made(ctx context.Context, push goAppPush, look func(queueId Id) (*EvsQueueEntry, error)) bool {
	if self.noted(push) {
		return true
	}
	of := func(repoId Id) bool { return repoId == push.repoId }
	self.stateLock.Lock()
	underWay := goAppKeysWhere(self.underWay, of)
	self.stateLock.Unlock()
	for _, ended := range underWay {
		select {
		case <-ended:
		case <-ctx.Done():
			return false
		}
	}
	self.stateLock.Lock()
	queueIds := goAppKeysWhere(self.queued, of)
	self.stateLock.Unlock()
	for _, queueId := range queueIds {
		entry, err := look(queueId)
		if err != nil || entry != nil && entry.State == EvsQueueWaiting {
			// asked again at the next change
			continue
		}
		self.stateLock.Lock()
		delete(self.queued, queueId)
		if entry != nil && entry.State == EvsQueueCommitted {
			self.noteWithLock(goAppPush{repoId: push.repoId, version: entry.CommitVersion})
		}
		self.stateLock.Unlock()
	}
	return self.noted(push)
}

// The keys whose values takes accepts.
func goAppKeysWhere[K comparable, V any](keyValues map[K]V, takes func(value V) bool) []K {
	keys := []K{}
	for key, value := range keyValues {
		if takes(value) {
			keys = append(keys, key)
		}
	}
	return keys
}

// Whether a push is this process's own.
func (self *goAppRun) wrote(ctx context.Context, repoId Id, signerId Id, version uint64) bool {
	return self.joinedAs(signerId) || signerId == self.deviceId && self.ownWrites.made(ctx, goAppPush{repoId: repoId, version: version}, self.network.evsQueued)
}
