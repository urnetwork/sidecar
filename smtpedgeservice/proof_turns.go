// What the checks of parts share in one edge (§14.7; owner decision 1214): the memory their proofs wait in, and the
// turns their checks take. Checking a part costs seconds of one core, so an edge runs few at once and says no early.
//
// Both hand out what they hold in an order no sender can jump: memory first come, first served; turns by network in
// rotation, each network's own in the order they came and at most ProofVerifyNetworkCount at once, so one network's
// hundred sends wait behind each other and not before another's one. A wait ends with the connection, or after
// ProofVerifyWaitTimeout; a wait past ProofVerifyWaitMaxCount others is refused at once.
//
// A connection holds the memory of one part at a time and asks for no more while it does, so waits for memory end.
//
// Safe for concurrent use. Nothing here holds a lock while it waits.

package smtpedgeservice

import (
	"context"
	"errors"
	"slices"
	"sync"

	"github.com/urnetwork/sidecar"
)

// The edge has no room or no turn for a part now.
var errSmtpProofBusy = errors.New("smtpedge has no turn for a part now")

// One wait for memory.
type smtpProofMemoryWait struct {
	byteCount int64
	ready     chan struct{}
}

// The octets of proofs an edge holds at once.
type smtpProofMemory struct {
	settings *SmtpEdgeSettings
	clock    sidecar.Clock

	stateLock sync.Mutex
	held      int64
	waits     []*smtpProofMemoryWait
}

func newSmtpProofMemory(settings *SmtpEdgeSettings, clock sidecar.Clock) *smtpProofMemory {
	return &smtpProofMemory{settings: settings, clock: clock}
}

// Hands memory to the waits at the front that fit.
func (self *smtpProofMemory) grantWithLock() {
	for 0 < len(self.waits) && self.held+self.waits[0].byteCount <= int64(self.settings.ProofMemoryMaxByteCount) {
		self.held += self.waits[0].byteCount
		close(self.waits[0].ready)
		self.waits = self.waits[1:]
	}
}

// Reserves byteCount octets, waiting for them. release gives them back, once.
func (self *smtpProofMemory) acquire(ctx context.Context, byteCount int64) (release func(), err error) {
	wait := &smtpProofMemoryWait{byteCount: byteCount, ready: make(chan struct{})}
	queued := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.settings.ProofVerifyWaitMaxCount <= len(self.waits) {
			return false
		}
		self.waits = append(self.waits, wait)
		self.grantWithLock()
		return true
	}()
	if !queued {
		return nil, errSmtpProofBusy
	}
	var once sync.Once
	release = func() {
		once.Do(func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.held -= byteCount
			self.grantWithLock()
		})
	}
	select {
	case <-wait.ready:
		return release, nil
	default:
	}
	select {
	case <-wait.ready:
		return release, nil
	case <-ctx.Done():
		err = ctx.Err()
	case <-self.clock.After(self.settings.ProofVerifyWaitTimeout):
		err = errSmtpProofBusy
	}
	granted := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		index := slices.Index(self.waits, wait)
		if index < 0 {
			return true
		}
		self.waits = slices.Delete(self.waits, index, index+1)
		// the wait behind it may fit where it did not
		self.grantWithLock()
		return false
	}()
	if granted {
		release()
	}
	return nil, err
}

// Octets reserved now.
func (self *smtpProofMemory) heldByteCount() int64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.held
}

// Parts waiting for memory now.
func (self *smtpProofMemory) waitCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.waits)
}

// One network's checks: those running and those waiting.
type smtpProofNetworkTurns struct {
	runningCount int
	waits        []chan struct{}
}

// The turns of an edge's checks.
type smtpProofTurns struct {
	settings *SmtpEdgeSettings
	clock    sidecar.Clock

	stateLock      sync.Mutex
	runningCount   int
	waitCount      int
	networkIdTurns map[sidecar.Id]*smtpProofNetworkTurns
	// the networks with a wait, the next to be served first
	rotation []sidecar.Id
}

func newSmtpProofTurns(settings *SmtpEdgeSettings, clock sidecar.Clock) *smtpProofTurns {
	return &smtpProofTurns{settings: settings, clock: clock, networkIdTurns: map[sidecar.Id]*smtpProofNetworkTurns{}}
}

// Hands turns out while there are any: to each network in rotation that may run another.
func (self *smtpProofTurns) grantWithLock() {
	for passed := 0; self.runningCount < self.settings.ProofVerifyCount && passed < len(self.rotation); {
		networkId := self.rotation[0]
		self.rotation = self.rotation[1:]
		turns := self.networkIdTurns[networkId]
		if self.settings.ProofVerifyNetworkCount <= turns.runningCount {
			self.rotation = append(self.rotation, networkId)
			passed += 1
			continue
		}
		passed = 0
		ready := turns.waits[0]
		turns.waits = turns.waits[1:]
		if 0 < len(turns.waits) {
			self.rotation = append(self.rotation, networkId)
		}
		turns.runningCount += 1
		self.runningCount += 1
		self.waitCount -= 1
		close(ready)
	}
}

// Waits for the network's turn. done ends it, once.
func (self *smtpProofTurns) take(ctx context.Context, networkId sidecar.Id) (done func(), err error) {
	ready := make(chan struct{})
	queued := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.settings.ProofVerifyWaitMaxCount <= self.waitCount {
			return false
		}
		turns := self.networkIdTurns[networkId]
		if turns == nil {
			turns = &smtpProofNetworkTurns{}
			self.networkIdTurns[networkId] = turns
		}
		if len(turns.waits) == 0 {
			self.rotation = append(self.rotation, networkId)
		}
		turns.waits = append(turns.waits, ready)
		self.waitCount += 1
		self.grantWithLock()
		return true
	}()
	if !queued {
		return nil, errSmtpProofBusy
	}
	var once sync.Once
	done = func() {
		once.Do(func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.runningCount -= 1
			turns := self.networkIdTurns[networkId]
			turns.runningCount -= 1
			self.forgetWithLock(networkId, turns)
			self.grantWithLock()
		})
	}
	select {
	case <-ready:
		return done, nil
	default:
	}
	select {
	case <-ready:
		return done, nil
	case <-ctx.Done():
		err = ctx.Err()
	case <-self.clock.After(self.settings.ProofVerifyWaitTimeout):
		err = errSmtpProofBusy
	}
	granted := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		turns := self.networkIdTurns[networkId]
		if turns == nil {
			return true
		}
		index := slices.Index(turns.waits, ready)
		if index < 0 {
			return true
		}
		turns.waits = slices.Delete(turns.waits, index, index+1)
		self.waitCount -= 1
		if len(turns.waits) == 0 {
			self.rotation = slices.DeleteFunc(self.rotation, func(id sidecar.Id) bool { return id == networkId })
		}
		self.forgetWithLock(networkId, turns)
		return false
	}()
	if granted {
		done()
	}
	return nil, err
}

// Drops a network with nothing running and nothing waiting.
func (self *smtpProofTurns) forgetWithLock(networkId sidecar.Id, turns *smtpProofNetworkTurns) {
	if turns.runningCount == 0 && len(turns.waits) == 0 {
		delete(self.networkIdTurns, networkId)
	}
}

// Checks running and waiting now.
func (self *smtpProofTurns) counts() (runningCount int, waitCount int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.runningCount, self.waitCount
}
