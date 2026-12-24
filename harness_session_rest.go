//go:build !ios_extension && !sidecar_http

// A session that nothing works in is free for the person's other devices (DESIGN-COMPUTE 7.10, 24.7). The device that has it gives the
// claim up SessionClaimRestAfter after its last step, and at once when the app leaves the screen, and keeps the agent open:
//
//	at rest   no turn, no job, no open question or approval, no parked call, no message that waits, no child at work, no device joined
//	give up   only with an answer from the vault, and only once the vault has everything of the run. Else the claim is kept and lapses
//	          by itself where this device goes away
//	wake      the next prompt takes the claim again before anything of the prompt is written down: one write against the version of this
//	          device's own release. Without an answer in SessionClaimOfflineAfter it goes on as offline. Where another device has the
//	          session by then, the prompt isn't taken: it ends with HarnessStopSessionMoved or HarnessStopSessionHeld, which name the device
//
// Nothing is renewed meanwhile, and nobody looks who has the session until then.

package sidecar

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Lets the claim go where isIdle says that nothing works in the session.
func (self *harnessSessionLease) restWhen(isIdle func() bool) {
	if self == nil || !self.goesOn {
		return
	}
	self.stateLock.Lock()
	self.isIdle, self.usedAt = isIdle, self.claims.clock.Now()
	self.stateLock.Unlock()
	select {
	case self.asked <- struct{}{}:
	default:
	}
}

// The session is worked in now.
func (self *harnessSessionLease) touch() {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.usedAt = self.claims.clock.Now()
}

// Keeps the claim until release, whether anything works or not.
func (self *harnessSessionLease) hold() (release func()) {
	if self == nil {
		return func() {}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.holdCount += 1
	return sync.OnceFunc(func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.holdCount -= 1
		self.usedAt = self.claims.clock.Now()
	})
}

func (self *harnessSessionLease) isResting() bool {
	if self == nil {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.standing == sessionResting
}

// When the claim may be given up, false for not as it stands.
func (self *harnessSessionLease) restAtWithLock() (time.Time, bool) {
	return self.usedAt.Add(self.claims.settings.SessionClaimRestAfter), self.isIdle != nil && self.holdCount == 0 && self.standing == sessionHeld
}

// Whether no step was taken since restAt was reckoned.
func (self *harnessSessionLease) isUnusedSince(restAt time.Time) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	at, may := self.restAtWithLock()
	return may && !restAt.Before(at)
}

// The claim as it stands once this device gave it up.
func (self *harnessSessionLease) released() sessionClaim {
	released := self.claim
	released.Released = true
	return released
}

// Gives the claim up where nothing works in the session. A later look at whether that is so comes no sooner than after another
// SessionClaimRestAfter.
func (self *harnessSessionLease) rest(ctx context.Context) {
	if self == nil || !self.goesOn {
		return
	}
	defer self.touch()
	operation, answers, end := self.operation(ctx, self.claims.settings.SessionClaimTimeout)
	defer end()
	select {
	case self.taking <- struct{}{}:
		defer func() { <-self.taking }()
	case <-operation.Done():
		return
	}
	self.stateLock.Lock()
	_, may := self.restAtWithLock()
	isIdle, sent, version := self.isIdle, self.sent, self.version
	self.stateLock.Unlock()
	if !may || !self.live() || !isIdle() || sent != nil && sent(operation) != nil {
		return
	}
	// a step that begins from here on waits for its turn to take the claim again (take)
	mark := func(standing sessionStanding) bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if standing == sessionResting && (self.standing != sessionHeld || self.holdCount != 0) || standing == sessionHeld && self.standing != sessionResting {
			return false
		}
		self.standing = standing
		return true
	}
	if !mark(sessionResting) {
		return
	}
	if !isIdle() {
		mark(sessionHeld)
		return
	}
	written, err := self.vault.write(operation, self.released(), version, self.claims.settings)
	if err != nil && self.ctx.Err() != nil {
		// the agent closes, which gives the claim up (release)
		mark(sessionHeld)
		return
	}
	if err != nil {
		// it may stand all the same, and the lease asks again (keep)
		standing, cause := self.judge(operation, answers, err)
		self.noted(ctx, standing, cause)
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.version = written
	if self.stopExpiry != nil {
		self.stopExpiry()
	}
	self.endProof()
	close(self.changed)
	self.changed = make(chan struct{})
}

// Takes a claim that was given up while idle again, before a prompt. The error says who has the session, or why it isn't known.
func (self *harnessSessionLease) wake(ctx context.Context) error {
	if !self.isResting() {
		return nil
	}
	return self.work(ctx)
}

// Whether nothing works in the agent's session and nothing in it waits.
func (self *harnessAgent) atRest() bool {
	isBusy, childIds := func() (bool, []Id) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		childIds := make([]Id, 0, len(self.childIds))
		for childId := range self.childIds {
			childIds = append(childIds, childId)
		}
		return self.closed || self.running || self.paused != nil || len(self.steering) != 0 || len(self.followUps) != 0, childIds
	}()
	if isBusy || self.jobs.atWork() || self.harness.parked.has(self.id) {
		return false
	}
	for _, childId := range childIds {
		if child, ok := self.harness.agentOf(childId); ok && !child.atRest() {
			return false
		}
	}
	return true
}

// Whether a job runs or waits to run.
func (self *harnessJobs) atWork() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.queued) != 0 {
		return true
	}
	for _, job := range self.idJobs {
		if job.result == nil {
			return true
		}
	}
	return false
}

// Whether a call of the agent waits outside its turn.
func (self *harnessParkedCalls) has(agentId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.agents[agentId]) != 0
}

// Gives up each session that nothing works in: the app leaves the screen, and may not run for long. Ends when each is given up or can't be.
func (self *Harness) restIdle(ctx context.Context) {
	agents := func() []*harnessAgent {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		agents := make([]*harnessAgent, 0, len(self.agents))
		for _, agent := range self.agents {
			agents = append(agents, agent)
		}
		return agents
	}()
	var resting sync.WaitGroup
	for _, agent := range agents {
		resting.Go(func() { agent.lease.rest(ctx) })
	}
	resting.Wait()
}

// How a prompt or a turn ends that the session doesn't let go on.
func harnessSessionEnd(err error) *harnessRunEnd {
	end := &harnessRunEnd{stopReason: harnessSessionStop(err), errorMessage: err.Error()}
	var moved *SessionMovedError
	var held *SessionClaimHeldError
	switch {
	case errors.As(err, &moved):
		end.device = moved.Device
	case errors.As(err, &held):
		end.device = held.Holder
	}
	return end
}
