// §11.10's hints and resets on the client (EVS1-M2-27): what the subscriber (evs_subscribe.go) does with a hint on
// evs:<repo_id> and a reset's notice, beside EvsClient.ReceiveHint's hinted version, which sends the next read past
// evs's head cache.
//
//	one past    a hint whose push sequence is one past the repo's last names the only commit between, so only its ref
//	            is read
//	skip        a hint further on, or the first since the start, sends the client to the window: every subscribed ref
//	            of the repo is read fresh. A whole-repo subscription also discovers refs the skipped hints may name
//	fall        a sequence at or below the last is a gap, after Redis lost the family or a master changed, never an
//	            alarm: every subscribed ref is read, and the new sequence adopted
//	reset       a reset notice that moved the repo's topic catches the repo up at once, fresh
//	incomplete  NoteIncompleteReset: a full resync of every subscribed repo, which a background daemon first delays by
//	            a random 0-10 min, so a resident's restart does not bring every daemon at once. The component calls it for
//	            a notice its generation's queue dropped, and for one that names no repo (evs_component.go)
//	start       the same resync once as the rounds begin, over the subscriptions the last run left: the push client keeps
//	            a version as applied before the read it asked for runs, so where the process ended in between no page
//	            names that commit again, and an app opened for minutes at a time never reaches the hourly resync
//	joined      a notice says evs may have moved past what it has answered, so each one is counted for what it may have
//	            moved before anything it wakes reads, and a read joins none begun at another count
//	            (evs_read_shared.go's head row): a hint counts for its ref, a reset's notice for its repo, and an
//	            incomplete reset, a new generation and a notice stream that opens again, before which notices may have
//	            been lost, for every ref. The readers one notice wakes still join each other
//
// Each only queues reads and wakes the rounds; none waits, as a hint's subscriber must not (PROTO-M1-06). A hint names
// no path and carries no authority: a read verifies whatever it finds.
//
// On every leg. Safe for concurrent use.

package sidecar

import (
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// How many notices a client received that refs may have moved: see the file header's joined row. Safe for concurrent
// use.
type evsNoticeCounts struct {
	stateLock sync.Mutex
	// for every ref of every repo
	allCount uint64
	// for every ref of a repo
	repoIdCounts map[Id]uint64
	refCounts    map[evsRefKey]uint64
}

// No notices.
func newEvsNoticeCounts() *evsNoticeCounts {
	return &evsNoticeCounts{repoIdCounts: map[Id]uint64{}, refCounts: map[evsRefKey]uint64{}}
}

// Any ref may have moved.
func (self *evsNoticeCounts) noteAll() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.allCount += 1
}

// Any ref of the repo may have moved.
func (self *evsNoticeCounts) noteRepo(repoId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.repoIdCounts[repoId] += 1
}

// The ref may have moved.
func (self *evsNoticeCounts) noteRef(key evsRefKey) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.refCounts[key] += 1
}

// The notices received that this ref may have moved. Each of the three only rises, so the count is the same twice only
// when none came between.
func (self *evsNoticeCounts) count(repoId Id, refId Id) uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.allCount + self.repoIdCounts[repoId] + self.refCounts[evsRefKey{repoId: repoId, refId: refId}]
}

// The notices received that any ref of the repo may have moved, the same twice only when none came between.
func (self *evsNoticeCounts) countRepo(repoId Id) uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	count := self.allCount + self.repoIdCounts[repoId]
	for key, refCount := range self.refCounts {
		if key.repoId == repoId {
			count += refCount
		}
	}
	return count
}

// The part of a hint every read relies on, in memory alone: the version it names, and its count. Returns the ref it
// names, false for a delta that names none, which counts for the repo.
func (self *EvsClient) takeHint(repoId Id, delta []byte) (Id, bool) {
	changed := &protocol.EvsHeadChanged{}
	err := proto.Unmarshal(delta, changed)
	refId := Id{}
	if err == nil {
		refId, err = IdFromBytes(changed.GetRefId())
	}
	if err != nil {
		self.notices.noteRepo(repoId)
		return Id{}, false
	}
	key := evsRefKey{repoId: repoId, refId: refId}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.hintedVersions[key] < changed.GetVersion() {
			self.hintedVersions[key] = changed.GetVersion()
		}
	}()
	self.notices.noteRef(key)
	return refId, true
}

// A hint's push sequence and the ref its EvsHeadChanged names: see the file header.
func (self *evsSubscriber) noteHint(repoId Id, sequence uint64, refId Id) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		held, known := self.repoSequences[repoId]
		self.repoSequences[repoId] = sequence
		if !self.followsWithLock(repoId) {
			return
		}
		if known && held < sequence && sequence-held == 1 {
			self.queueSyncWithLock(repoId, &refId, false, self.client.clock.Now())
			return
		}
		now := self.client.clock.Now()
		self.queueSyncWithLock(repoId, &refId, true, now)
		discovery := evsDiscoverMoved
		if known && sequence <= held {
			self.invalidateDiscoveryWithLock(repoId)
			discovery = evsDiscoverAll
		}
		self.queueDiscoveryWithLock(repoId, discovery, true, now)
	}()
	self.wakeRounds()
}

// A reset's notice for repoId's topic at version: see the file header.
func (self *evsSubscriber) noteResync(repoId Id, version uint64) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		// the reset is the new baseline, whatever it shows
		self.repoSequences[repoId] = version
		if self.followsWithLock(repoId) {
			self.invalidateDiscoveryWithLock(repoId)
			self.queueDiscoveryWithLock(repoId, evsDiscoverAll, true, self.client.clock.Now())
		}
	}()
	self.wakeRounds()
}

// See NoteIncompleteReset.
func (self *evsSubscriber) noteIncompleteReset() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.queueFullResyncWithLock()
	}()
	self.wakeRounds()
}

// Owes every subscribed repo a read, at once, or on a background daemon a random time below SubscribeResetMaxWait on.
// Nothing with no subscription, whose first read its lease brings.
func (self *evsSubscriber) queueFullResyncWithLock() {
	if self.loaded && len(self.subscriptions) == 0 {
		return
	}
	wait := time.Duration(0)
	if self.client.settings.SubscribeBackground {
		wait = self.random(self.client.settings.SubscribeResetMaxWait)
	}
	at := self.client.clock.Now().Add(wait)
	if self.resetResyncAt.IsZero() || at.Before(self.resetResyncAt) {
		self.resetResyncAt = at
	}
}

// A reset's notice that evs:<repo_id> moved without a hint (§6.8's PushReset, a versions refetch, a clock's fall), at
// the version it shows: the repo's subscribed refs are read at once, fresh. It never blocks.
func (self *EvsClient) ReceiveResync(repoId Id, version uint64) {
	self.notices.noteRepo(repoId)
	self.subscriber.noteResync(repoId, version)
}

// A reset the push client could not complete: every subscribed repo is read again, a background daemon first waiting
// a random time below SubscribeResetMaxWait (§11.10's gap row). It never blocks.
func (self *EvsClient) NoteIncompleteReset() {
	self.notices.noteAll()
	self.subscriber.noteIncompleteReset()
}
