//go:build !ios_extension && !sidecar_http

// A lease that goes on without a network is in harness_session_standing.go.
//
// The holder's local fence starts before its CAS. A delayed write can cost
// the holder its lease. It can never extend the time that an observer must
// wait to take the same version. All times are on one harness's clock.
//
// On Community the store is on another device, and a run goes on while that
// device can't be reached (R-HARN-13, D-HARN-17, QD-2094). A renewal it never
// answered leaves the lease as it was, without a term, and is asked again as
// the link returns. What the store then says decides: this claim is renewed,
// and a claim another device took meanwhile ends the run.
//
// A store that is read-only until the network pays refuses every device's
// claim alike, and local models run in every state of the balance
// (DESIGN-COMPUTE.md 9.9). So a run goes on there too, and one whose session
// no device has claimed yet starts without a claim, written as soon as the
// store takes it.
package sidecar

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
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
	// something was heard of the claim, or a turn asked for it to be read again
	asked chan struct{}
	// The run was open on this device before the app was started again, or before another device took it (harness_session_moved.go).
	resumes bool
	// The store may have a claim of this lease, since one was asked for.
	mayStand atomic.Bool
	// The card of the session's agent, where it began before the card was written (harness_late_card.go). Set before the agent is
	// published, nil for every other agent.
	agentCard atomic.Pointer[harnessLateCard]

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
	standing sessionStanding
	askedAt  time.Time
	// when a look or a claim last said that this device has the session, zero for never
	heldAt        time.Time
	isLate        bool
	changed       chan struct{}
	takingAnswers *storeAnswers
	// the device that the session was lost to, and whether it went on there
	lostToId Id
	isMoved  bool

	// the claim that was free and that this one took the place of, nil for none; not kept for a session that goes on offline
	prior *sessionClaim
	// given back, not given up: nothing went on here
	isBack  bool
	version uint64
	start   time.Time
	// zero while the session has no claim that the store could have
	until      time.Time
	stopExpiry func() bool
	// the store's holder gave the last renewal no answer, or the store is read-only, and the term doesn't run
	away bool
	// when the last renewal that a read-only store refused was begun, zero where the term stands still for another reason
	refused time.Time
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
	return self.startIn(ctx, func(vault *sessionClaimVault) (*harnessSessionLease, error) {
		return self.acquireIn(ctx, runId, vault)
	})
}

// Has take claim a session that starts, in the vault made where this device's member has none yet and this device may
// make it. The log names a vault seconds before the store takes anything of it, and a claim refused for that is taken
// again once the vault is finished: the person who was let in a moment ago did nothing wrong.
func (self *harnessSessionClaims) startIn(ctx context.Context, take func(vault *sessionClaimVault) (*harnessSessionLease, error)) (*harnessSessionLease, error) {
	vault, err := self.openCurrent()
	if err != nil {
		if self.makeVault == nil {
			return nil, err
		}
		if vault, err = self.openMade(ctx); err != nil {
			return nil, err
		}
	}
	lease, err := take(vault)
	if err == nil || self.makeVault == nil || !recordVaultInTheMaking(err) {
		return lease, err
	}
	if vault, err = self.openMade(ctx); err != nil {
		return nil, err
	}
	return take(vault)
}

// The vault once makeVault has it made. The error keeps why it isn't.
func (self *harnessSessionClaims) openMade(ctx context.Context) (*sessionClaimVault, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if self.owner != nil {
		unwatch := context.AfterFunc(self.owner, cancel)
		defer unwatch()
	}
	if err := self.makeVault(ctx); errors.Is(err, ErrEvsNoStatementPoster) {
		return nil, errSessionClaimNoVault
	} else if err != nil {
		return nil, &sessionClaimError{cause: err}
	}
	return self.openCurrent()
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
	// the run is a new one, of which nothing went anywhere
	begins bool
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
	attempt, answers := withStoreAnswers(attempt)
	if self.owner != nil {
		unwatch := context.AfterFunc(self.owner, stop)
		defer unwatch()
	}
	claim := sessionClaim{Format: 1, RunId: runId, Holder: vault.device, LeaseId: NewId(), DurationMillis: term.Milliseconds()}
	if lease.goesOn {
		if err := lease.first(attempt, claim); err != nil {
			return nil, err
		}
		if how.begins {
			lease.noteUntold()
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
	holder, read, err := self.observeClaim(attempt, vault, runId)
	for errors.Is(err, errSessionClaimOvertaken) && attempt.Err() == nil {
		// where many agents work in one vault at once, their writes can overtake every read one makes
		answers.forget()
		holder, read, err = self.observeClaim(attempt, vault, runId)
		if attempt.Err() != nil && errors.Is(err, errSessionClaimStoreAway) {
			// the time ended in a later try, but the store had answered: another device that holds it is not away
			err = errSessionClaimOvertaken
		}
	}
	if err != nil {
		return nil, err
	}
	prior, version := read.claim, read.version
	if how.expected != 0 && version != how.expected {
		return nil, ErrSessionClaimUnavailable
	}
	if holder != (Id{}) && !lease.isFromBefore(holder) {
		return nil, self.refusal(attempt, vault, runId, holder)
	}
	if err := vault.movedBy(prior); err != nil && how.resumes {
		return nil, err
	}
	start := self.clock.Now()
	// a session some device held, now or before, still needs its claim: only a verified absence starts without one
	isNew := version == 0 && vault.attached == nil
	written, err := self.write(attempt, vault, claim, version, read.takesWritesMs, isNew)
	unclaimed := isNew && errors.Is(err, errSessionClaimStoreReadOnly)
	if err != nil && !unclaimed {
		// A competing first writer that won the CAS also has a name.
		if winner, _, readErr := self.observe(attempt, vault, runId); readErr == nil && winner != (Id{}) {
			_ = self.startWaits(attempt, vault, runId)
			return nil, &SessionClaimHeldError{Holder: winner}
		}
		if errors.Is(err, errSessionClaimStoreReadOnly) {
			// the session's holder can't renew there either, so its unchanged claim shows no lapse
			self.forget(runId)
		}
		return nil, err
	}
	lease.enter(claim)
	lease.prior = self.before(prior)
	if unclaimed {
		lease.startUnclaimed(start)
	} else if !lease.install(start, written) {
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
		!self.until.IsZero() && (version <= self.version || start.Before(self.start) || !self.away && !self.goesOn && sessionLeaseElapsed(self.start, now, self.until)) {
		return false
	}
	if self.stopExpiry != nil {
		self.stopExpiry()
	}
	self.proveWithLock()
	self.version = version
	self.runTermWithLock(start, until)
	return true
}

// Has the proof of an own session begin again where it had ended. Any other lease ended with it.
func (self *harnessSessionLease) proveWithLock() {
	if self.goesOn && self.proof.Err() != nil {
		self.proof, self.endProof = context.WithCancel(self.ctx)
	}
}

// Ends the claim's proof at until, unless a renewal moves that or finds a reason for the term to stand still.
func (self *harnessSessionLease) runTermWithLock(start time.Time, until time.Time) {
	version := self.version
	self.start, self.until, self.away, self.refused = start, until, false, time.Time{}
	self.stopExpiry = ClockAfterFuncAtAsync(self.claims.clock, until, func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.version == version && !self.away {
			self.endProof()
		}
	})
}

// Starts a lease at version 0, which has no claim in the store and so no term. The first renewal the store takes writes
// the claim.
func (self *harnessSessionLease) startUnclaimed(start time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.start, self.away, self.stopExpiry = start, true, func() bool { return false }
}

// Keeps an own session's claim proved in a store that is read-only until the network pays, whose write began at start and
// which said just before it that the session has this lease's claim, its release, or none, at version. No other device can
// take the session there either.
func (self *harnessSessionLease) standReadOnly(start time.Time, version uint64) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.ctx.Err() != nil {
		return false
	}
	if self.stopExpiry != nil {
		self.stopExpiry()
	}
	self.proveWithLock()
	self.version, self.start, self.away, self.refused = version, start, true, start
	return true
}

// What the first claim of a session, of a renewal that began at start and failed with err, leaves of the term. One that
// got no answer may stand in the store, where another device can see it lapse. So may an earlier one, which came there
// while the renewal read that there was none: the term runs from before that read. One that a read-only store refused
// leaves the session without a claim, and so without a term.
func (self *harnessSessionLease) firstClaimFailed(start time.Time, err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if errors.Is(err, errSessionClaimUnanswered) {
		self.stopExpiry()
		self.runTermWithLock(start, start.Add(time.Duration(self.claim.DurationMillis)*time.Millisecond))
	} else if errors.Is(err, errSessionClaimStoreReadOnly) {
		self.until, self.away = time.Time{}, true
	}
}

// Whether what the store has of the session leaves it to this lease: the lease's own claim, no older than version, or no
// claim at all where the store has yet to take one.
func (self *harnessSessionLease) stands(claim *sessionClaim, current uint64, version uint64) bool {
	if claim == nil {
		return version == 0
	}
	return *claim == self.claim && version <= current
}

// Keeps a lease that is still good past its term, until the store's holder answers or the store takes writes again.
// refused is when the renewal began that a read-only store refused, zero for an absent holder. False where the lease is
// already over.
func (self *harnessSessionLease) waitOut(refused time.Time) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.ctx.Err() != nil || !self.away && sessionLeaseElapsed(self.start, self.claims.clock.Now(), self.until) {
		return false
	}
	self.away, self.refused = true, refused
	self.stopExpiry()
	return true
}

// Whether a lease whose renewal, begun at begun, the store never answered goes on for now. A store that was read-only
// when it last answered may take another device's claim since, so the term runs again from that answer: silence never
// extends it. A holder that was away and now answers, but only with what others overtook, may take one from this renewal
// on, so the term runs again from there. A session with no claim in the store is one no other device can know of, and
// waits on.
func (self *harnessSessionLease) outlastsSilence(begun time.Time) bool {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.away && !self.until.IsZero() {
			start := self.refused
			if start.IsZero() {
				start = begun
			}
			self.runTermWithLock(start, start.Add(time.Duration(self.claim.DurationMillis)*time.Millisecond))
		}
	}()
	return self.live()
}

// A local admission fence. A stopped elapsed clock during sleep cannot extend the wall deadline.
func (self *harnessSessionLease) live() bool {
	if self == nil {
		return true
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	now := self.claims.clock.Now()
	return self.proof.Err() == nil && (self.away || !sessionLeaseElapsed(self.start, now, self.until))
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

// Whether this device still speaks for the session, by what it holds itself: the
// term no other device can take over within, or the absence of the store's holder
// since (QD-2094), and its own authority. A model call and a tool ask this and
// never wait for the store (§34.10). The claim is read again beside them, since a
// clock that froze with its device cannot tell that the term is over.
func (self *harnessSessionLease) holds() bool {
	if self == nil {
		return true
	}
	if !self.live() {
		return false
	}
	if !self.vault.current(true) {
		self.cancel()
		return false
	}
	select {
	case self.asked <- struct{}{}:
	default:
	}
	return true
}

// Whether the store shows that this lease no longer holds the session. A store
// that can't be read shows nothing: the next renewal decides that.
func (self *harnessSessionLease) superseded(version uint64) bool {
	operation, cancel := self.request(self.ctx)
	defer cancel()
	claim, current, err := self.read(operation)
	return err == nil && !self.stands(claim, current, version)
}

// Keeps an idle or busy session reserved until loss or close.
func (self *harnessSessionLease) maintain() {
	defer close(self.done)
	defer self.cancel()
	renewAt := self.nextRenewal()
	// the link's next move while the store's holder is away, else nil, which never fires
	var moved <-chan struct{}
	for {
		self.stateLock.Lock()
		version := self.version
		self.stateLock.Unlock()
		renew := ClockAfterAt(self.claims.clock, renewAt)
		for waiting := true; waiting; {
			select {
			case <-self.ctx.Done():
				return
			case <-self.vault.swapped:
				return
			case <-moved:
				waiting = false
			case <-renew:
				waiting = false
			case <-self.asked:
				// a renewal that is due reads the claim itself
				if waiting = self.claims.clock.Now().Before(renewAt); waiting && self.superseded(version) {
					return
				}
			}
		}
		// taken before the attempt, so a holder that returns during it is asked again at once
		moved = self.vault.moved()
		begun := self.claims.clock.Now()
		if err := self.renew(); err == nil {
			renewAt, moved = self.nextRenewal(), nil
		} else if errors.Is(err, errSessionClaimStoreAway) && self.waitOut(time.Time{}) || errors.Is(err, errSessionClaimStoreReadOnly) && self.waitOut(begun) {
			renewAt = self.claims.clock.Now().Add(self.claims.settings.SessionClaimRenewAfter)
		} else if errors.Is(err, errSessionClaimUnanswered) && self.outlastsSilence(begun) {
			// no other device can take the session within the term, which ends this lease where no answer comes
			renewAt = self.claims.clock.Now().Add(self.claims.settings.SessionClaimTimeout)
		} else {
			return
		}
	}
}

// When a lease whose last renewal succeeded is renewed again.
func (self *harnessSessionLease) nextRenewal() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.start.Add(self.claims.settings.SessionClaimRenewAfter)
}

// One renewal. It writes over the version just read: an earlier one whose answer
// was lost with the link may have raised it, and the lease id proves it ours.
// The store also finishes a write whose sender gave up on it, so an earlier one
// can land after that read. This one is then made again over what the next read
// finds, which ends the lease where it is another device's claim.
func (self *harnessSessionLease) renew() error {
	begun := self.claims.clock.Now()
	version, takesWritesMs, err := self.confirm(self.ctx)
	if err != nil {
		return err
	}
	unclaimed := version == 0
	start, next, err := self.write(version, takesWritesMs)
	for errors.Is(err, errSessionClaimMoved) {
		current, takesWritesMs, checkErr := self.confirm(self.ctx)
		if checkErr != nil {
			err = checkErr
			break
		}
		if current <= version {
			// a store that refuses the write and shows no other version is asked no more
			break
		}
		version = current
		start, next, err = self.write(version, takesWritesMs)
	}
	if err != nil {
		if unclaimed {
			self.firstClaimFailed(begun, err)
		}
		return err
	}
	if !self.install(start, next) {
		return ErrSessionClaimUnavailable
	}
	return nil
}

// Writes the claim over version, whose read said takesWritesMs, and answers when that began, from which the term counts,
// and the version written.
func (self *harnessSessionLease) write(version uint64, takesWritesMs uint64) (time.Time, uint64, error) {
	start := self.claims.clock.Now()
	operation, cancel := self.request(self.ctx)
	defer cancel()
	next, err := self.claims.write(operation, self.vault, self.claim, version, takesWritesMs, true)
	if errors.Is(err, errSessionClaimStoreAway) && operation.Err() != nil {
		// the device that holds the store just answered this renewal's read, so it is slow and not away: the term, in
		// which no other device can take the session, runs on
		err = errSessionClaimUnanswered
	}
	return start, next, err
}

// One bounded request to the store, for a lease that ends with its proof.
func (self *harnessSessionLease) request(ctx context.Context) (context.Context, context.CancelFunc) {
	operation, cancel := context.WithCancel(ctx)
	stopWait := self.claims.clock.AfterFunc(self.claims.settings.SessionClaimTimeout, cancel)
	return operation, func() {
		stopWait()
		cancel()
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
	ctx, cancel := self.request(owner)
	defer cancel()
	if sent != nil && sent(ctx) != nil {
		return
	}
	prior, current, err := self.read(ctx)
	if err != nil || prior == nil || *prior != self.claim || current != version {
		return
	}
	released := self.claim
	if self.isBack {
		released.DurationMillis = sessionClaimBackMillis
	} else {
		released.Released = true
	}
	if _, err := self.claims.write(ctx, self.vault, released, version, 0, true); err == nil && self.isBack {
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
	// at once, so that nobody who finds the session open is told that it still waits
	delete(self.waitingRuns, agent.run.Id())
	agent.lease.restWhen(agent.sessionAtRest)
	return nil
}

// Whether a child of this agent has a session of the person's own: not below a scheduled run, nor one whose claim is elsewhere.
func (self *harnessAgent) ownSession() bool {
	return self == nil || self.lease == nil || self.lease.goesOn
}

// Reads the clock again after this device slept or its clock was set forward: ends the proof of each claim whose term is
// over by it, and with it each run but the person's own, which asks for its claim again at once and ends where another device
// has it. The lease's timers stop while the device sleeps, so the calls and commands under way would go on after it wakes for
// what was left of them, while another device may have taken the session (QD-2094). It never blocks.
func (self *Harness) checkClock() {
	leases := []*harnessSessionLease{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, agent := range self.agents {
			if agent.lease != nil {
				leases = append(leases, agent.lease)
			}
		}
	}()
	for _, lease := range leases {
		lease.checkTerm()
	}
}

// Ends the claim's proof where its term is over, and has the person's own session ask for the claim at once (keep). A clock that was set
// back shows none: the next use and the next renewal judge that.
func (self *harnessSessionLease) checkTerm() {
	isOver := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.away || clockBeforeEnd(self.claims.clock.Now(), self.until) {
			return false
		}
		self.endProof()
		return true
	}()
	if !isOver || !self.goesOn {
		return
	}
	select {
	case self.asked <- struct{}{}:
	default:
	}
}

// Losing the session ends work immediately and then drains the agent.
func (self *harnessAgent) closeOnLeaseLoss() {
	if self.lease != nil {
		context.AfterFunc(self.lease.ctx, func() {
			if !self.isClosed() {
				self.harness.log.Warningf("[harness]run %s ends: its session claim no longer stands", self.lease.claim.RunId)
			}
			self.Close()
		})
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
// While the store's holder is away the lease stands as it last knew it.
func (self *harnessSessionLease) verify(ctx context.Context) bool {
	if self != nil && self.goesOn {
		standing, _ := self.check(ctx, self.claims.settings.SessionClaimTimeout)
		return standing == sessionHeld && self.live()
	}
	if self == nil || !self.live() || ctx.Err() != nil {
		return false
	}
	_, _, err := self.confirm(ctx)
	if ctx.Err() != nil || errors.Is(err, errSessionClaimUnanswered) {
		// silence proves nothing for this use and nothing against the lease, whose renewals and term go on judging it
		return false
	}
	if err != nil && !errors.Is(err, errSessionClaimStoreAway) {
		self.cancel()
		return false
	}
	return true
}

// The version at which the store has this claim, 0 for none yet, and for how long it says that it has taken writes
// (sessionClaimVault.readWithBreak). errSessionClaimStoreAway where
// the store's holder gave no answer and everything this device can judge itself
// still holds, errSessionClaimUnanswered where any other store gave none or the
// time ended first; any other error where the lease is lost.
func (self *harnessSessionLease) confirm(ctx context.Context) (uint64, uint64, error) {
	self.stateLock.Lock()
	version := self.version
	self.stateLock.Unlock()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(self.ctx, cancel)
	defer stop()
	operation, stopRead := self.request(ctx)
	defer stopRead()
	claim, current, takesWritesMs, err := self.readWithBreak(operation)
	away := errors.Is(err, errSessionClaimStoreAway)
	if away {
		// the read may have used up its time
		stopRead()
		var stopGate context.CancelFunc
		operation, stopGate = self.request(ctx)
		defer stopGate()
	} else if errors.Is(err, errSessionClaimUnanswered) {
		return 0, 0, err
	} else if err != nil || !self.stands(claim, current, version) {
		return 0, 0, ErrSessionClaimUnavailable
	}
	if !self.vault.current(true) {
		return 0, 0, ErrSessionClaimUnavailable
	}
	attached := self.vault.attached == nil || self.vault.attached(operation)
	if !self.live() {
		return 0, 0, ErrSessionClaimUnavailable
	}
	if operation.Err() != nil {
		// the time ended before the answer was judged, which says nothing of the claim
		return 0, 0, errSessionClaimUnanswered
	}
	if !attached {
		return 0, 0, ErrSessionClaimUnavailable
	}
	return current, takesWritesMs, err
}

// A receiver already authenticated for a session must additionally verify
// the current authority of the exact open agent before exposing the run.
func (self *harnessAgent) sessionHeld(ctx context.Context) bool {
	return self != nil && self.lease != nil && self.run != nil && self.run.Id() == self.lease.claim.RunId &&
		!self.lease.claims.stopping() && self.lease.verify(ctx) && self.lease.admitsWork() && !self.isClosed()
}
