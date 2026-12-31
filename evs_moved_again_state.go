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
	merged bool
	// a vault, which may be merged into after the look
	vault bool
	// a look before the record was bound here, which tells whether a merge made the vault and not who stands for its merge
	// streams
	unbound bool
	// forgotten since (forget), all but that merge streams are all the vault may owe
	forgotten bool
	signerIds []Id
	lookedAt  uint64
}

// When this device first saw what is owed in a repo, and the end of a repo admin it saw it for.
type evsMovedSeen struct {
	time time.Time
	end  uint64
	// whoever signed there and is gone with no position in the log, as with a role, that it saw it for
	unplacedIds []Id
	// a history was owed, which a base waits for, not a vault's merge streams alone
	history bool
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
	// since when this device has found each repo that its store has yet to open so, none once a look found it open
	unopenedTimes map[Id]time.Time
	// when this device first saw a history owed in the repo, none once nothing is. A base is held from then
	seen map[Id]*evsMovedSeen
	// the same of the keys, which wait for a turn alone, so that they shorten no base's hold
	seenKeysTimes map[Id]time.Time
	// the repo a pass ended at, after which the next goes on, so that one that fails keeps no other waiting
	passedId Id
	// a base was held, so what it was for is still to be saved
	held bool
	// one value once a base is held, which starts the wait before it is saved again
	heldSignal chan struct{}
	// the last pass left a history to be signed for, which a base waits for
	owing bool
	// one signing at a time, so that this device files one RepoAdmin of itself
	signing chan struct{}
	// looks at a vault's merge streams, nil until the record is bound to this client
	records evsMovedRecords
	// a test's store, in place of EvsRepo's calls, and its writer
	look func(ctx context.Context, repoId Id, leavingIds []Id) (*evsMovedLook, error)
	sign func(ctx context.Context, repoId Id, owed []*EvsMovedOwed) error
	save func(ctx context.Context)
}

// What this device's last look at the repo found, nil for none and for one that has to come again (unbound, forgotten).
func (self *evsMovedAgainState) knownOf(repoId Id) *evsMovedKnown {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if known := self.known[repoId]; known != nil && !known.unbound && !known.forgotten {
		return known
	}
	return nil
}

// The record's part of a look, nil until it is bound.
func (self *evsMovedAgainState) boundRecords() evsMovedRecords {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.records
}

// Binds the record's part of a look.
func (self *evsMovedAgainState) bindRecords(records evsMovedRecords) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.records = records
}

// Whether this device's last look found that the repo has no ref a merge moved, so that all it may owe is a vault's merge
// streams, which no base has to wait for: readers judge who stands for them in the state now, never at a pin. A signing
// has that look forgotten and changes nothing of it, whether the signature stands or not.
func (self *evsMovedAgainState) streamsAlone(repoId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	known := self.known[repoId]
	return known != nil && !known.unbound && known.vault && !known.merged
}

// Whether this device looked at the repo, and whether another look could find something owed there: whoever signed stands
// no more, or a device ended since the look, which may have signed after it. A repo no merge made never has any, but for
// a vault, into which another may be merged later.
func (self *evsMovedAgainState) due(state *ConfigState, repoId Id) (looked bool, due bool) {
	known := self.knownOf(repoId)
	if known == nil {
		return false, true
	}
	if !known.merged && !known.vault {
		return true, false
	}
	return true, known.lookedAt < state.movedNewestEnd(repoId) ||
		slices.ContainsFunc(known.signerIds, func(signerId Id) bool { return !EvsRepoAdminStands(state, repoId, signerId) })
}

// Whether the log and this device's last look tell of an admin of the repo who is gone: one its rows name that ended past
// the position passed, or one who signed there. A repo that is due without it needs a look only because some device
// ended, which most often signed nothing there.
func (self *evsMovedAgainState) adminGone(state *ConfigState, repoId Id, passed uint64) bool {
	if _, end := state.movedRowAdminsGone(repoId, nil); passed < end {
		return true
	}
	known := self.knownOf(repoId)
	return known != nil && slices.ContainsFunc(known.signerIds, func(signerId Id) bool { return !EvsRepoAdminStands(state, repoId, signerId) })
}

// Whether one of leavingIds signed in the repo, as this device's last look found it.
func (self *evsMovedAgainState) signedBy(repoId Id, leavingIds []Id) bool {
	known := self.knownOf(repoId)
	return known != nil && slices.ContainsFunc(known.signerIds, func(signerId Id) bool { return slices.Contains(leavingIds, signerId) })
}

// Remembers what a look at state found.
func (self *evsMovedAgainState) keep(repoId Id, look *evsMovedLook, lookedAt uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.known == nil {
		self.known = map[Id]*evsMovedKnown{}
	}
	self.known[repoId] = &evsMovedKnown{merged: look.merged, vault: look.vault, unbound: look.unbound, signerIds: look.signerIds, lookedAt: lookedAt}
	delete(self.unopenedTimes, repoId)
}

// How long from now until the next look at a repo that a look at now found not open yet: as long as this device has found
// it so already, MovedAgainRetryWait at least and MovedAgainMaxRetryWait at most. That doubles the time between two looks
// however many more the log's moves bring, of which a merge makes many while it brings its repos.
func (self *evsMovedAgainState) unopenedWait(settings *EvsSettings, repoId Id, now time.Time) time.Duration {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	since, ok := self.unopenedTimes[repoId]
	if !ok {
		if self.unopenedTimes == nil {
			self.unopenedTimes = map[Id]time.Time{}
		}
		self.unopenedTimes[repoId], since = now, now
	}
	return min(max(now.Sub(since), settings.MovedAgainRetryWait), settings.MovedAgainMaxRetryWait)
}

// Whether ownId, which may form the repo's group, has to ask who vouches for the keys a merge carried in: it never did, a
// device ended since, or whoever vouched may form the group no more. Never for a repo this device has not seen to be a
// merge's; for a vault that is one, also while the record that looks at its merge streams is not bound.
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

// Forgets a look, so that the next asks the store again. That a vault owes merge streams at most stays known
// (streamsAlone): a store that does not answer then keeps no base waiting for them.
func (self *evsMovedAgainState) forget(repoId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if known := self.known[repoId]; known != nil && !known.unbound && known.vault && !known.merged {
		self.known[repoId] = &evsMovedKnown{vault: true, forgotten: true}
	} else {
		delete(self.known, repoId)
	}
}

// When this device first saw the history owed in the repo at state, now the first time. goneIds signed it, or may have,
// and end is their newest end, 0 where the log names none. Once a base passed the end it was seen for, a later one is seen
// anew: else a hold that ended once would hold no base for the next device either. An end that the log gives no position
// is later where it was not seen before and no base passed it. history is false of a vault's merge streams alone.
func (self *evsMovedAgainState) seenTime(state *ConfigState, repoId Id, goneIds []Id, end uint64, history bool, now time.Time) time.Time {
	unplacedIds := slices.DeleteFunc(slices.Clone(goneIds), func(goneId Id) bool {
		return state.movedAdminEnd(repoId, goneId) != 0 || state.movedEndPassed(repoId, goneId)
	})
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if seen := self.seen[repoId]; seen != nil {
		// one that administers the repo again ends anew the next time
		seenIds := slices.DeleteFunc(slices.Clone(seen.unplacedIds), func(seenId Id) bool { return EvsRepoAdminStands(state, repoId, seenId) })
		laterIds := slices.DeleteFunc(slices.Clone(unplacedIds), func(goneId Id) bool { return slices.Contains(seenIds, goneId) })
		if end <= seen.end && len(laterIds) == 0 || state.Base().GetVersion() < seen.end {
			seen.unplacedIds, seen.history = append(seenIds, laterIds...), history
			return seen.time
		}
	}
	if end == 0 || len(unplacedIds) != 0 {
		end = state.Pin().GetVersion()
	}
	if self.seen == nil {
		self.seen = map[Id]*evsMovedSeen{}
	}
	self.seen[repoId] = &evsMovedSeen{time: now, end: end, unplacedIds: unplacedIds, history: history}
	return now
}

// When this device first saw that nobody vouches for the repo's keys, now the first time.
func (self *evsMovedAgainState) seenKeysTime(repoId Id, now time.Time) time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if seen, ok := self.seenKeysTimes[repoId]; ok {
		return seen
	}
	if self.seenKeysTimes == nil {
		self.seenKeysTimes = map[Id]time.Time{}
	}
	self.seenKeysTimes[repoId] = now
	return now
}

// Whether a history was owed in the repo as this device saw it last, though it forgot that look since, and whether the
// newest base passed the end that it saw it for.
func (self *evsMovedAgainState) owedSeen(state *ConfigState, repoId Id) (owed bool, passed bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	seen := self.seen[repoId]
	if seen == nil || !seen.history {
		return false, false
	}
	return true, seen.end <= state.Base().GetVersion()
}

// No history is owed in the repo.
func (self *evsMovedAgainState) clearSeen(repoId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.seen, repoId)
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
	before := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		before := self.held
		self.held = held
		return before
	}()
	if held {
		configSignal(self.heldBase())
	}
	return before
}

// Holds one value once a base was held since it was last read.
func (self *evsMovedAgainState) heldBase() chan struct{} {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.heldSignal == nil {
		self.heldSignal = make(chan struct{}, 1)
	}
	return self.heldSignal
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

// Calls do for each i below count, in turn and at most parallelCount at once, until one answers false. Returns once every
// call it made has.
func evsMovedEach(count int, parallelCount int, do func(i int) bool) {
	var stateLock sync.Mutex
	next, stopped := 0, false
	take := func() (int, bool) {
		stateLock.Lock()
		defer stateLock.Unlock()
		if stopped || count <= next {
			return 0, false
		}
		next += 1
		return next - 1, true
	}
	var workers sync.WaitGroup
	for range min(max(parallelCount, 1), count) {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for {
				i, ok := take()
				if !ok {
					return
				}
				if !do(i) {
					func() {
						stateLock.Lock()
						defer stateLock.Unlock()
						stopped = true
					}()
				}
			}
		}()
	}
	workers.Wait()
}
