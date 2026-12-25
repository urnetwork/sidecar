// What this device remembers of the repos merges made and who signed for them (sidecar_moved_again.go).

package sidecar

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"
)

// A base waits until another repo admin has signed for what a device that is gone moved into a repo.
var ErrConfigBaseMovedOwed = errors.New("config writer: the base waits for what a removed device moved into a repo to be signed for again")

// What a look at a repo found, and at which position of the log.
type evsMovedKnown struct {
	merged    bool
	signerIds []Id
	lookedAt  uint64
}

// Who vouched for the keys a merge carried into a repo at a look, the zero id where they need nobody, and at which
// position of the log.
type evsMovedKeysKnown struct {
	voucherId Id
	lookedAt  uint64
}

// What an EvsClient knows of merged repos. In memory: a device that starts looks at each repo it may sign in once.
type evsMovedAgainState struct {
	stateLock sync.Mutex
	known     map[Id]*evsMovedKnown
	// apart from known, since a base's look asks for the history alone
	knownKeys map[Id]*evsMovedKeysKnown
	// when this device first saw a history owed in the repo, none once nothing is. A base is held from then
	seenTimes map[Id]time.Time
	// the same of the keys, which wait for a turn alone, so that they shorten no base's hold
	seenKeysTimes map[Id]time.Time
	// the repo a pass ended at, after which the next goes on, so that one that fails keeps no other waiting
	passedId Id
	// a base was held, so what it was for is still to be saved
	held bool
	// the last pass left a history to be signed for, which a base waits for
	owing bool
	// one signing at a time, so that this device files one RepoAdmin of itself
	signing chan struct{}
	// a test's store, in place of EvsRepo's calls
	look func(ctx context.Context, repoId Id, leavingIds []Id) (*evsMovedLook, error)
	sign func(ctx context.Context, repoId Id, owed []*EvsMovedOwed) error
}

// Whether this device looked at the repo, and whether another look could find something owed there: whoever signed stands
// no more, or a device ended since the look, which may have signed after it. A repo no merge made never has any.
func (self *evsMovedAgainState) due(state *ConfigState, repoId Id) (looked bool, due bool) {
	known := func() *evsMovedKnown {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.known[repoId]
	}()
	if known == nil {
		return false, true
	}
	if !known.merged {
		return true, false
	}
	return true, known.lookedAt < state.movedNewestEnd(repoId) ||
		slices.ContainsFunc(known.signerIds, func(signerId Id) bool { return !EvsRepoAdminStands(state, repoId, signerId) })
}

// Remembers what a look at state found.
func (self *evsMovedAgainState) keep(repoId Id, look *evsMovedLook, lookedAt uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.known == nil {
		self.known = map[Id]*evsMovedKnown{}
	}
	self.known[repoId] = &evsMovedKnown{merged: look.merged, signerIds: look.signerIds, lookedAt: lookedAt}
}

// Whether ownId, which may form the repo's group, has to ask who vouches for the keys a merge carried in: it never did, a
// device ended since, or whoever vouched may form the group no more. Never for a repo this device has not seen to be a
// merge's.
func (self *evsMovedAgainState) keysDue(state *ConfigState, repoId Id, ownId Id) bool {
	known, keys := func() (*evsMovedKnown, *evsMovedKeysKnown) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.known[repoId], self.knownKeys[repoId]
	}()
	if known == nil || !known.merged || GkmFormSignerAllowed(state, repoId, ownId) != nil {
		return false
	}
	return keys == nil || keys.lookedAt < state.movedNewestEnd(repoId) ||
		keys.voucherId != (Id{}) && GkmFormSignerAllowed(state, repoId, keys.voucherId) != nil
}

// Remembers that nobody has to vouch for the repo's keys at a look at lookedAt, since voucherId does.
func (self *evsMovedAgainState) keepKeys(repoId Id, voucherId Id, lookedAt uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.knownKeys == nil {
		self.knownKeys = map[Id]*evsMovedKeysKnown{}
	}
	self.knownKeys[repoId] = &evsMovedKeysKnown{voucherId: voucherId, lookedAt: lookedAt}
}

// Forgets a look, so that the next asks the store again.
func (self *evsMovedAgainState) forget(repoId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.known, repoId)
}

// When this device first saw a history owed in the repo, now the first time.
func (self *evsMovedAgainState) seenTime(repoId Id, now time.Time) time.Time {
	return self.seenIn(&self.seenTimes, repoId, now)
}

// seenTime for the keys.
func (self *evsMovedAgainState) seenKeysTime(repoId Id, now time.Time) time.Time {
	return self.seenIn(&self.seenKeysTimes, repoId, now)
}

// The repo's time in seenTimes, set to now where there is none.
func (self *evsMovedAgainState) seenIn(seenTimes *map[Id]time.Time, repoId Id, now time.Time) time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if seen, ok := (*seenTimes)[repoId]; ok {
		return seen
	}
	if *seenTimes == nil {
		*seenTimes = map[Id]time.Time{}
	}
	(*seenTimes)[repoId] = now
	return now
}

// No history is owed in the repo.
func (self *evsMovedAgainState) clearSeen(repoId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.seenTimes, repoId)
}

// Nobody has to vouch for the repo's keys.
func (self *evsMovedAgainState) clearSeenKeys(repoId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.seenKeysTimes, repoId)
}

// Sets whether a pass left a history to be signed for.
func (self *evsMovedAgainState) setOwing(owing bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.owing = owing
}

// Whether the last pass left one.
func (self *evsMovedAgainState) isOwing() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.owing
}

// Sets whether a base was held, answering what was set before.
func (self *evsMovedAgainState) swapHeld(held bool) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	before := self.held
	self.held = held
	return before
}

// repoIds from the one after where the last pass ended, and round.
func (self *evsMovedAgainState) passOrder(repoIds []Id) []Id {
	passedId := func() Id {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.passedId
	}()
	first := max(slices.IndexFunc(repoIds, func(repoId Id) bool { return 0 < repoId.Cmp(passedId) }), 0)
	return append(slices.Clone(repoIds[first:]), repoIds[:first]...)
}

// A pass ended at repoId.
func (self *evsMovedAgainState) passed(repoId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.passedId = repoId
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
