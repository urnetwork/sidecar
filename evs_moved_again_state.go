// What this device remembers of the merged repos an admin of which ended (sidecar_moved_again.go).

package sidecar

import (
	"context"
	"errors"
	"sync"
	"time"
)

// A base waits until another repo admin has signed for what a device that is gone moved into a repo.
var ErrConfigBaseMovedOwed = errors.New("config writer: the base waits for what a removed device moved into a repo to be signed for again")

// The key the state holds each repo's word under: what it knew at one end of an admin is worth nothing at a later one. A
// suspended device's end has no position of its own, so the admins that ended are part of it.
type evsMovedAgainKey struct {
	repoId  Id
	endedAt uint64
	admins  string
}

// The key by which one end of a repo's admins is known.
func evsMovedAgainKeyOf(ended *configEndedAdmins) evsMovedAgainKey {
	return evsMovedAgainKey{repoId: ended.repoId, endedAt: ended.endedAt, admins: ended.admins}
}

// What an EvsClient knows of the repos an admin of which ended. In memory: a restarted device looks at each once.
type evsMovedAgainState struct {
	stateLock sync.Mutex
	// ends after which this device found nothing owed
	settled map[evsMovedAgainKey]bool
	// when this device first saw an end
	seenTimes map[evsMovedAgainKey]time.Time
	// a base was held, so what it was for is still to be saved
	held bool
	// one signing at a time, so that this device files one RepoAdmin of itself
	signing chan struct{}
	// a test's signing, in place of signRepoMovedAgain's own
	sign func(ctx context.Context, repoId Id) error
}

// Whether nothing is owed after the end.
func (self *evsMovedAgainState) isSettled(ended *configEndedAdmins) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.settled[evsMovedAgainKeyOf(ended)]
}

// Notes that nothing is owed after the end, which no later look asks the store about.
func (self *evsMovedAgainState) settle(ended *configEndedAdmins) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.settled == nil {
		self.settled = map[evsMovedAgainKey]bool{}
	}
	key := evsMovedAgainKeyOf(ended)
	self.settled[key] = true
	delete(self.seenTimes, key)
}

// When this device first saw the end, now the first time.
func (self *evsMovedAgainState) seenTime(ended *configEndedAdmins, now time.Time) time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	key := evsMovedAgainKeyOf(ended)
	if seen, ok := self.seenTimes[key]; ok {
		return seen
	}
	if self.seenTimes == nil {
		self.seenTimes = map[evsMovedAgainKey]time.Time{}
	}
	self.seenTimes[key] = now
	return now
}

// Sets whether a base was held, answering what was set before.
func (self *evsMovedAgainState) swapHeld(held bool) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	before := self.held
	self.held = held
	return before
}

// The lock of one signing, or ctx's end.
func (self *evsMovedAgainState) lockSigning(ctx context.Context) (unlock func(), err error) {
	signing := func() chan struct{} {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.signing == nil {
			self.signing = make(chan struct{}, 1)
		}
		return self.signing
	}()
	select {
	case signing <- struct{}{}:
		return func() { <-signing }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
