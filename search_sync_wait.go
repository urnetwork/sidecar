//go:build !ios_extension

// How long one search waits, in all, for syncs of the signed logs it opens (QD-1721; Search.RecordSyncWaitTimeout).
// A vault's index rows, the team directory's age and a remote indexer's record hits open only on a log read whole, and
// a sync marks its log incomplete while it reads. So a search that starts during a sync waits for that sync to end.
// Once the search has waited its limit, a log still being read is reported as a gap.
//
// A search carries its wait in its context. The engine gives each new search one, unless its caller already did: a
// remote search gives one to itself and to the search of the cache it opens, a tool call one no longer than its own
// wait_ms, and a search across networks one to all of them. A context that carries none waits for no sync, such as that
// of search_status, of a background sync, and of an indexer that serves another device's search.

package sidecar

import (
	"context"
	"sync"
	"time"
)

// The key under which a context carries its search's wait.
type searchSyncWaitKey struct{}

// What is left of one search's wait. Safe for concurrent use.
type searchSyncWait struct {
	clock Clock

	stateLock sync.Mutex
	left      time.Duration
}

// ctx with a wait of at most limit on clock, or ctx itself where it carries a wait already. A limit that is not positive
// waits for no sync.
func withSearchSyncWait(ctx context.Context, clock Clock, limit time.Duration) context.Context {
	if searchSyncWaitOf(ctx) != nil {
		return ctx
	}
	return context.WithValue(ctx, searchSyncWaitKey{}, &searchSyncWait{clock: clock, left: limit})
}

// ctx with from's wait, so that both draw on one; ctx itself where from carries none.
func shareSearchSyncWait(ctx context.Context, from context.Context) context.Context {
	wait := searchSyncWaitOf(from)
	if wait == nil {
		return ctx
	}
	return context.WithValue(ctx, searchSyncWaitKey{}, wait)
}

// The wait ctx carries, nil for none.
func searchSyncWaitOf(ctx context.Context) *searchSyncWait {
	wait, _ := ctx.Value(searchSyncWaitKey{}).(*searchSyncWait)
	return wait
}

// What is left.
func (self *searchSyncWait) remaining() time.Duration {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.left
}

// Bounds one wait by what is left (RecordReader.viewSynced's bound): the context it ends with, and the release, which
// takes the time the wait used from what is left. The search gives its slot up as it waits, and has one again once
// released, unless ctx ended first (searchAdmission).
func (self *searchSyncWait) bound(ctx context.Context) (context.Context, func()) {
	waitCtx, cancel := context.WithCancel(ctx)
	left := self.remaining()
	if left <= 0 {
		cancel()
		return waitCtx, func() {}
	}
	started := self.clock.Now()
	stop := self.clock.AfterFunc(left, cancel)
	admission := searchAdmissionOf(ctx)
	admission.yield()
	return waitCtx, func() {
		stop()
		cancel()
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.left -= self.clock.Now().Sub(started)
		}()
		// where ctx ended, whoever goes on holds again or stops at ctx
		admission.hold(ctx)
	}
}
