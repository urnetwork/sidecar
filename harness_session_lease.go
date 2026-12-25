//go:build !ios_extension && !sidecar_http

// A lease that goes on without a network is in harness_session_standing.go.
//
// The holder's local fence starts before its CAS. A delayed write can cost
// the holder its lease. It can never extend the time that an observer must
// wait to take the same version. All times are on one harness's clock.
package sidecar

import (
	"context"
	"sync"
	"time"
)

// One successful acquisition, through shutdown or loss of authority.
type harnessSessionLease struct {
	claims *harnessSessionClaims
	runId  Id
	vault  *sessionClaimVault
	claim  sessionClaim
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	// The person's own session, on the device that they work on (harness_session_standing.go). ctx then ends only once the session is
	// lost or closed; any other lease's ends with the claim's proof.
	goesOn bool
	// one at a time asks for the claim anew
	taking chan struct{}
	// something was heard of the claim
	asked chan struct{}
	// The run was open on this device before the app was started again, or before another device took it (harness_session_moved.go).
	resumes bool

	stateLock sync.Mutex
	// Whether the vault has all of the run: nil answers yes. Set before the agent is published, nil where there is no run in the vault.
	sent func(ctx context.Context) error
	// whether nothing works in the session, nil for a claim that is kept until the end; its last step; and what keeps it all the same
	isIdle    func() bool
	usedAt    time.Time
	holdCount int
	// ends with the claim's proof, and is another one once the claim is proved again
	proof    context.Context
	endProof context.CancelFunc
	// what the last look said and when, and whether it was only late; changed is closed at each change of it
	standing      sessionStanding
	askedAt       time.Time
	isLate        bool
	changed       chan struct{}
	takingAnswers *storeAnswers
	// the device that the session was lost to, and whether it went on there
	lostToId Id
	isMoved  bool

	// the claim that was free and that this one took the place of, nil for none; not kept for a session that goes on offline
	prior *sessionClaim
	// given back, not given up: nothing went on here
	isBack     bool
	version    uint64
	start      time.Time
	until      time.Time
	stopExpiry func() bool
	// Installed before publication. Cleanup is conditional on this exact
	// companion version even if the old claim has already expired.
	enclaveVersion uint64
}

// Explicitly isolated harnesses have no sidecar or shared vault. Every
// Sidecar installs a claim source, even before its first enrollment.
func (self *harnessSessionClaims) acquire(ctx context.Context, runId Id) (*harnessSessionLease, error) {
	if self == nil {
		return nil, nil
	}
	if self.stopping() {
		return nil, ErrHarnessClosed
	}
	vault, err := self.openCurrent()
	if err != nil {
		return nil, err
	}
	return self.acquireIn(ctx, runId, vault)
}

// Acquire on the exact enrollment and namespace checked by the caller.
func (self *harnessSessionClaims) acquireIn(ctx context.Context, runId Id, vault *sessionClaimVault) (*harnessSessionLease, error) {
	return self.acquireVersion(ctx, runId, vault, 0)
}

// An admitted successor may consume only the very version it observed
// held by its predecessor. Even a later release invalidates that proof.
func (self *harnessSessionClaims) acquireVersion(ctx context.Context, runId Id, vault *sessionClaimVault, expected uint64) (*harnessSessionLease, error) {
	return self.acquireLease(ctx, runId, vault, sessionClaimStart{expected: expected})
}

// How a claim is asked for.
type sessionClaimStart struct {
	// the one version that may be taken, 0 for any that is free
	expected uint64
	// see harnessSessionLease
	goesOn  bool
	resumes bool
}

// Takes the claim on a run's session and returns the lease on it, once the claim settings are sound.
func (self *harnessSessionClaims) acquireLease(ctx context.Context, runId Id, vault *sessionClaimVault, how sessionClaimStart) (*harnessSessionLease, error) {
	settings := self.settings
	term := settings.SessionClaimDuration
	if term < time.Millisecond || term > settings.SessionClaimMaxDuration || term%time.Millisecond != 0 ||
		settings.SessionClaimRenewAfter <= 0 || settings.SessionClaimRenewAfter >= term ||
		settings.SessionClaimObservationCount <= 0 || settings.SessionClaimTimeout <= 0 ||
		how.goesOn && (settings.SessionClaimOfflineAfter <= 0 || settings.SessionClaimAskAgainAfter <= 0) {
		return nil, ErrSessionClaimUnavailable
	}
	lease := &harnessSessionLease{claims: self, runId: runId, vault: vault, goesOn: how.goesOn && storeTellsNoAnswer, resumes: how.resumes,
		taking: make(chan struct{}, 1), asked: make(chan struct{}, 1), changed: make(chan struct{})}
	if !self.begin(lease) {
		return nil, ErrHarnessClosed
	}
	acquired := false
	defer func() {
		if !acquired {
			self.finish(lease)
		}
	}()
	if !vault.current(true) {
		return nil, ErrSessionClaimUnavailable
	}
	attempt, stop := context.WithCancel(ctx)
	defer stop()
	if self.owner != nil {
		unwatch := context.AfterFunc(self.owner, stop)
		defer unwatch()
	}
	claim := sessionClaim{Format: 1, RunId: runId, Holder: vault.device, LeaseId: NewId(), DurationMillis: term.Milliseconds()}
	if lease.goesOn {
		if err := lease.first(attempt, claim); err != nil {
			return nil, err
		}
		acquired = true
		go lease.keep()
		if self.stopping() {
			lease.release()
			return nil, ErrHarnessClosed
		}
		return lease, nil
	}
	stopWait := self.clock.AfterFunc(settings.SessionClaimTimeout, stop)
	defer stopWait()
	holder, prior, version, err := self.observeClaim(attempt, vault, runId)
	if err != nil {
		return nil, err
	}
	if how.expected != 0 && version != how.expected {
		return nil, ErrSessionClaimUnavailable
	}
	if holder != (Id{}) && !lease.isFromBefore(holder) {
		return nil, &SessionClaimHeldError{Holder: holder}
	}
	if err := vault.movedBy(prior); err != nil && how.resumes {
		return nil, err
	}
	start := self.clock.Now()
	written, err := vault.write(attempt, claim, version, settings)
	if err != nil {
		// A competing first writer that won the CAS also has a name.
		if winner, _, readErr := self.observe(attempt, vault, runId); readErr == nil && winner != (Id{}) {
			return nil, &SessionClaimHeldError{Holder: winner}
		}
		return nil, err
	}
	lease.enter(claim)
	lease.prior = self.before(prior)
	if !lease.install(start, written) {
		lease.cancel()
		return nil, ErrSessionClaimUnavailable
	}
	acquired = true
	go lease.maintain()
	if self.stopping() {
		lease.release()
		return nil, ErrHarnessClosed
	}
	return lease, nil
}

// Starts the lease's life under its claim, before the claim is written.
func (self *harnessSessionLease) enter(claim sessionClaim) {
	self.claim = claim
	self.ctx, self.cancel = context.WithCancel(context.Background())
	self.done = make(chan struct{})
	// for a lease that ends with its proof they are the same
	self.proof, self.endProof = self.ctx, self.cancel
}

// A renewal can move the fence only while the previous lease is live. A
// deadline on the clock remains armed even while the network call blocks.
func (self *harnessSessionLease) install(start time.Time, version uint64) bool {
	until := start.Add(time.Duration(self.claim.DurationMillis) * time.Millisecond)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	now := self.claims.clock.Now()
	if self.ctx.Err() != nil || sessionLeaseElapsed(start, now, until) ||
		self.version != 0 && (version <= self.version || start.Before(self.start) || !self.goesOn && sessionLeaseElapsed(self.start, now, self.until)) {
		return false
	}
	if self.stopExpiry != nil {
		self.stopExpiry()
	}
	if self.goesOn && self.proof.Err() != nil {
		self.proof, self.endProof = context.WithCancel(self.ctx)
	}
	self.version, self.start, self.until = version, start, until
	self.stopExpiry = ClockAfterFuncAtAsync(self.claims.clock, until, func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.version == version {
			self.endProof()
		}
	})
	return true
}

// A local admission fence. A stopped elapsed clock during sleep cannot extend the wall deadline.
func (self *harnessSessionLease) live() bool {
	if self == nil {
		return true
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	now := self.claims.clock.Now()
	return self.proof.Err() == nil && !sessionLeaseElapsed(self.start, now, self.until)
}

// Work stops before the normal close path gives up the live version.
func (self *harnessSessionLease) admitsWork() bool {
	return self == nil || !self.claims.stopping() && self.open()
}

// A lease belongs to one agent for its entire open life. An unattached
// harness cannot infer ownership from a matching device id.
func (self *harnessSessionLease) lifetime() (context.Context, context.CancelFunc) {
	if self == nil {
		return context.WithCancel(context.Background())
	}
	return context.WithCancel(self.ctx)
}

// Keeps an idle or busy session reserved until loss or close.
func (self *harnessSessionLease) maintain() {
	defer close(self.done)
	defer self.cancel()
	for {
		self.stateLock.Lock()
		renewAt := self.start.Add(self.claims.settings.SessionClaimRenewAfter)
		version := self.version
		self.stateLock.Unlock()
		select {
		case <-self.ctx.Done():
			return
		case <-self.vault.swapped:
			return
		case <-ClockAfterAt(self.claims.clock, renewAt):
		}
		if !self.verify(self.ctx) {
			return
		}
		start := self.claims.clock.Now()
		operation, cancel := context.WithCancel(self.ctx)
		stopWait := self.claims.clock.AfterFunc(self.claims.settings.SessionClaimTimeout, cancel)
		next, err := self.vault.write(operation, self.claim, version, self.claims.settings)
		stopWait()
		cancel()
		if err != nil || !self.install(start, next) {
			return
		}
	}
}

// Call after the last work stopped. A failed release falls back to expiry.
// Never look up a new version to clear, even for the same device.
// A released claim says that the vault has all of the run: who goes on with it asks about nothing that this device may have done
// (harness_act_mark.go). With something still to be sent the claim lapses instead.
func (self *harnessSessionLease) release() {
	if self == nil {
		return
	}
	defer self.claims.finish(self)
	if self.enclaveVersion != 0 {
		// Retire the companion independently even if the ordinary
		// release could not read a current version within its deadline.
		defer self.retireEnclaveRun()
	}
	self.cancel()
	<-self.done
	self.stateLock.Lock()
	if self.stopExpiry != nil {
		self.stopExpiry()
	}
	version, standing, sent := self.version, self.standing, self.sent
	self.stateLock.Unlock()
	if version == 0 || standing != sessionHeld {
		// never taken, given up already, or nobody to give it back to now: it lapses by itself
		return
	}
	owner := self.claims.owner
	if owner == nil {
		owner = context.Background()
	}
	ctx, cancel := context.WithCancel(owner)
	defer cancel()
	stopWait := self.claims.clock.AfterFunc(self.claims.settings.SessionClaimTimeout, cancel)
	defer stopWait()
	if sent != nil && sent(ctx) != nil {
		return
	}
	prior, current, err := self.vault.read(ctx, self.claim.RunId, self.claims.settings)
	if err != nil || prior == nil || *prior != self.claim || current != version {
		return
	}
	released := self.claim
	if self.isBack {
		released.DurationMillis = sessionClaimBackMillis
	} else {
		released.Released = true
	}
	if _, err := self.vault.write(ctx, released, version, self.claims.settings); err == nil && self.isBack {
		self.claims.stateLock.Lock()
		defer self.claims.stateLock.Unlock()
		self.claims.givenBack = &sessionClaimGivenBack{claim: released, prior: self.prior}
	}
}

// Admission also checks for a shutdown while a claim or journal write was
// pending. A late result must not leave an agent renewing after Close.
func (self *Harness) publishSessionAgent(agent *harnessAgent) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.sessionClaims.stopping() {
		return ErrHarnessClosed
	}
	if self.agents[agent.id] != nil || !agent.lease.open() {
		return ErrSessionClaimUnavailable
	}
	self.agents[agent.id] = agent
	agent.lease.restWhen(agent.atRest)
	return nil
}

// Whether a child of this agent has a session of the person's own: not below a scheduled run, nor one whose claim is elsewhere.
func (self *harnessAgent) ownSession() bool {
	return self == nil || self.lease == nil || self.lease.goesOn
}

// Losing the session ends work immediately and then drains the agent.
func (self *harnessAgent) closeOnLeaseLoss() {
	if self.lease != nil {
		context.AfterFunc(self.lease.ctx, self.Close)
	}
}

// Stop at the earlier bound. Some monotonic clocks pause while a device
// sleeps. A backward wall jump is also reason to reestablish ownership.
func sessionLeaseElapsed(start, now, until time.Time) bool {
	return now.Before(start) || !now.Before(until) ||
		now.Round(0).Before(start.Round(0)) || !now.Round(0).Before(until.Round(0))
}

// A fresh check before resuming, executing work or granting Join. In
// particular, a sleeping device may have lost its entire local term. A
// concurrent renewal by this very lease can only raise the path version.
func (self *harnessSessionLease) verify(ctx context.Context) bool {
	if self != nil && self.goesOn {
		standing, _ := self.check(ctx, self.claims.settings.SessionClaimTimeout)
		return standing == sessionHeld && self.live()
	}
	if self == nil || !self.live() || ctx.Err() != nil {
		return false
	}
	self.stateLock.Lock()
	version := self.version
	self.stateLock.Unlock()
	operation, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(self.ctx, cancel)
	defer stop()
	stopWait := self.claims.clock.AfterFunc(self.claims.settings.SessionClaimTimeout, cancel)
	defer stopWait()
	claim, current, err := self.vault.read(operation, self.claim.RunId, self.claims.settings)
	if err != nil || claim == nil || *claim != self.claim || current < version || !self.vault.current(true) ||
		self.vault.attached != nil && !self.vault.attached(operation) || operation.Err() != nil || !self.live() {
		if ctx.Err() == nil {
			self.cancel()
		}
		return false
	}
	return true
}

// A receiver already authenticated for a session must additionally verify
// the current authority of the exact open agent before exposing the run.
func (self *harnessAgent) sessionHeld(ctx context.Context) bool {
	return self != nil && self.lease != nil && self.run != nil && self.run.Id() == self.lease.claim.RunId &&
		!self.lease.claims.stopping() && self.lease.verify(ctx) && self.lease.admitsWork() && !self.isClosed()
}
