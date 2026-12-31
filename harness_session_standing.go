//go:build !ios_extension && !sidecar_http

// How the person's own session goes on without a network, on the device they work on (DESIGN-COMPUTE 7.10, 24.7; it amends
// QD-2094, by which any failed look ended the session).
//
// One look at the session's claim has one of four answers:
//
//	held      the claim was read now and is this lease's
//	offline   the store did not answer (storeDidNotAnswer), or not in time. Who has the session is unknown, and the turn goes on: each
//	          device writes its own run only, so whatever another device did meanwhile, neither writes over the other
//	unproved  an answer that proves nothing: a refusal, a connection that isn't safe, a claim that doesn't read. The turn stops with
//	          the reason. The agent stays open, and its next prompt asks again. A store that asks to come again after a wait is asked again
//	          first, for as long as SessionClaimTimeout
//	lost      another device took the claim, or this device may no longer hold it. The agent closes
//
// Beside these a session is at rest once this device gave the claim up, since nothing works in it (harness_session_rest.go).
//
// So nobody who answers can keep a device going: only silence does, and that can't be told from no network.
//
// The claim's proof is something else than the session: it ends with its term, and at once at any answer but held. What needs the
// claim itself hangs on the proof (live, verify, proved): another device's Join, and each outward action (HarnessRun.authorize), but for
// one that the person approves on this device while the store is silent (HarnessRun.actsAway).
// While the claim isn't proved the lease asks for it every SessionClaimAskAgainAfter, against the version that it last had.
//
// A store that is read-only until the network pays refuses every device's claim alike. Where its answer just before says that this
// device has the session, that it gave it up and nobody took it, or that no device ever had it, the session is held there, with no term
// (standReadOnly). It is refused one write to learn that, and then says in each answer to a read whether it still takes none
// (harness_session_unpaid.go).
//
// An enclave's session, a scheduled run's and an attached one's end with their proof (goesOn is false). Their steps ask nothing of the
// store and never wait for it (holds).

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"time"
)

// See the file header.
type sessionStanding int

const (
	sessionHeld sessionStanding = iota
	sessionOffline
	sessionUnproved
	sessionLost
	sessionResting
)

var (
	// The turn stopped, the session wasn't lost: the connection's certificate isn't the store's, as behind a hotel's sign-in page.
	ErrSessionConnectionUnsafe = fmt.Errorf("%w: this connection isn't safe or needs a sign-in", ErrSessionClaimUnavailable)
	// The turn stopped, the session wasn't lost: the store answered, and the answer doesn't say that this device has it.
	ErrSessionUnconfirmed = fmt.Errorf("%w: your vault didn't confirm that this device has the session", ErrSessionClaimUnavailable)
	// An outward action needs the claim, which can't be read now. Nothing was sent.
	ErrSessionActionWaits = fmt.Errorf("%w: nothing was sent, since this device can't check now whether the session went on elsewhere", ErrSessionClaimUnavailable)
)

// The claim of a run on the device that the person works on: the start and the turns go on while the store doesn't answer.
func (self *harnessSessionClaims) acquireOwn(ctx context.Context, runId Id) (*harnessSessionLease, error) {
	if self == nil {
		return nil, nil
	}
	if self.stopping() {
		return nil, ErrHarnessClosed
	}
	return self.startIn(ctx, func(vault *sessionClaimVault) (*harnessSessionLease, error) {
		return self.acquireLease(ctx, runId, vault, sessionClaimStart{goesOn: true, begins: true})
	})
}

// One operation on the claim: it ends with the lease and at limit. A store with too many writes at once names a wait, most often 5 s, and
// the request goes again after it (evsHttp.send, retryRefusingNothing). That is no refusal, so the operation then lasts as long as one
// that nobody waits for.
func (self *harnessSessionLease) operation(ctx context.Context, limit time.Duration) (context.Context, *storeAnswers, func()) {
	operation, cancel := context.WithCancelCause(ctx)
	stop := context.AfterFunc(self.ctx, func() { cancel(context.Canceled) })
	operation, answers := withStoreAnswers(operation)
	late := func() { cancel(errStoreLate) }
	longest := self.claims.settings.SessionClaimTimeout
	stopWait := self.claims.clock.AfterFunc(limit, func() {
		if longest <= limit || !self.isAskedToWait(answers, longest) {
			late()
			return
		}
		stopLonger := self.claims.clock.AfterFunc(longest-limit, late)
		context.AfterFunc(operation, func() { stopLonger() })
	})
	return operation, answers, func() {
		stopWait()
		stop()
		cancel(context.Canceled)
	}
}

// Whether the store asked to come again, within limit: this operation, or the one that asks for the claim now and that it waits for.
func (self *harnessSessionLease) isAskedToWait(answers *storeAnswers, limit time.Duration) bool {
	self.stateLock.Lock()
	underWay := self.takingAnswers
	self.stateLock.Unlock()
	return answers.asksLater(limit) || 0 < len(self.taking) && underWay.asksLater(limit)
}

// What a failed read or write says. A refusal counts whenever it came, also before the time limit.
func (self *harnessSessionLease) judge(operation context.Context, answers *storeAnswers, err error) (sessionStanding, error) {
	switch {
	case !self.vault.current(true):
		return sessionLost, ErrSessionClaimUnavailable
	case storeWasSilent(operation, answers, err):
		return sessionOffline, cmp.Or(context.Cause(operation), err)
	case errors.Is(err, errSessionClaimOvertaken) && self.live():
		// the vault's other writers came between each time, which says nothing of the claim: its term, in which no other device can take
		// the session, runs on and isn't extended
		return sessionHeld, nil
	}
	return sessionUnproved, cmp.Or(answers.refused(), err)
}

// Reads the claim of a lease that is live.
func (self *harnessSessionLease) look(ctx context.Context, limit time.Duration) (sessionStanding, error) {
	self.stateLock.Lock()
	version, isReadOnly := self.version, !self.refused.IsZero()
	self.stateLock.Unlock()
	operation, answers, end := self.operation(ctx, limit)
	defer end()
	claim, current, err := self.read(operation)
	switch {
	case err != nil:
		return self.judge(operation, answers, err)
	case !self.vault.current(true):
		return sessionLost, ErrSessionClaimUnavailable
	case claim != nil && *claim == self.released():
		if isReadOnly && current == version && self.claims.isUnpaid(self.vault) {
			// taken again where the store takes no claim, and no other device's either (standReadOnly)
			return sessionHeld, nil
		}
		return sessionResting, nil
	case claim != nil && *claim != self.claim:
		return sessionLost, self.lostTo(claim)
	case claim == nil && version == 0:
		// a read-only store has yet to take the first one
		return sessionHeld, nil
	case claim == nil || current < version:
		return sessionUnproved, ErrSessionClaimUnavailable
	}
	return sessionHeld, nil
}

// Asks for the claim against the version that this lease last had, and writes it anew: after its term, after an absence, for a run
// that began offline, and to renew it. It reads first, since a write whose answer was lost may stand, but for a claim that it gave up
// itself: one write takes that again, unless another device has it by then. One at a time.
func (self *harnessSessionLease) take(ctx context.Context, limit time.Duration, renew bool) (sessionStanding, error) {
	operation, answers, end := self.operation(ctx, limit)
	defer end()
	select {
	case self.taking <- struct{}{}:
		defer func() { <-self.taking }()
	case <-operation.Done():
		// what the one under way has heard so far
		self.stateLock.Lock()
		if self.takingAnswers != nil {
			answers = self.takingAnswers
		}
		self.stateLock.Unlock()
		return self.judge(operation, answers, context.Cause(operation))
	}
	self.stateLock.Lock()
	self.takingAnswers = answers
	isResting, restVersion := self.standing == sessionResting, self.version
	self.stateLock.Unlock()
	if isResting && renew {
		// given up since the renewal was due
		return sessionResting, nil
	}
	if isResting && !self.claims.isUnpaid(self.vault) {
		if !self.vault.current(true) {
			return sessionLost, ErrSessionClaimUnavailable
		}
		start := self.claims.clock.Now()
		written, err := self.claims.write(operation, self.vault, self.claim, restVersion, 0, false)
		if err == nil {
			if !self.install(start, written) {
				return sessionUnproved, ErrSessionClaimUnavailable
			}
			return sessionHeld, nil
		}
		// what a store that has every push wait says no more, the read below finds out (sessionClaimVault.unpaid)
		isReadOnly := errors.Is(err, errSessionClaimStoreReadOnly) || evsHasPushesWait(answers.refused())
		if standing, cause := self.judge(operation, answers, err); standing != sessionUnproved || !evsCreationConflict(err) && !isReadOnly {
			return standing, cause
		}
		answers.forget()
	}
	for isFirst := true; ; isFirst = false {
		read, err := self.claims.read(operation, self.vault, self.claim.RunId)
		for errors.Is(err, errSessionClaimOvertaken) && operation.Err() == nil {
			// where many agents work in one vault at once, their writes can overtake every read one makes
			answers.forget()
			read, err = self.claims.read(operation, self.vault, self.claim.RunId)
		}
		if err != nil {
			return self.judge(operation, answers, err)
		}
		if !self.vault.current(true) {
			return sessionLost, ErrSessionClaimUnavailable
		}
		claim, version := read.claim, read.version
		self.stateLock.Lock()
		last := self.version
		self.stateLock.Unlock()
		switch {
		case claim != nil && *claim == self.claim:
			if !renew && self.live() {
				return sessionHeld, nil
			}
		case last != 0 && claim != nil && *claim == self.released():
			// given up while nothing worked here, and nobody took it
		case last != 0 && (claim == nil || version < last):
			return sessionUnproved, ErrSessionClaimUnavailable
		case last != 0:
			return sessionLost, self.lostTo(claim)
		default:
			// not taken yet
			if err := self.vault.movedBy(claim); err != nil && self.resumes {
				return sessionLost, err
			}
			if holder := self.claims.heldBy(self.vault, self.claim.RunId, read); holder != (Id{}) && !self.isFromBefore(holder) {
				if holder == self.vault.device {
					// this device's own, which another lease here still has: it lapses by itself
					_ = self.claims.startWaits(operation, self.vault, self.claim.RunId)
					return sessionOffline, &SessionClaimHeldError{Holder: holder}
				}
				cause := self.claims.refusal(operation, self.vault, self.claim.RunId, holder)
				if errors.Is(cause, errSessionClaimStoreReadOnly) {
					return sessionUnproved, cause
				}
				return sessionLost, cause
			}
		}
		start := self.claims.clock.Now()
		isFree := claim == nil || *claim == self.claim || last != 0 && *claim == self.released()
		if isFree && self.claims.isUnpaid(self.vault) {
			start = read.begun
		} else {
			self.mayStand.Store(true)
		}
		written, err := self.claims.write(operation, self.vault, self.claim, version, read.takesWritesMs, isFree)
		if errors.Is(err, errSessionClaimStoreReadOnly) && evsHasPushesWait(answers.refused()) {
			// the read said so, and not the write's refusal
			start = read.begun
		}
		if err == nil {
			if !self.install(start, written) {
				return sessionUnproved, ErrSessionClaimUnavailable
			}
			return sessionHeld, nil
		}
		if errors.Is(err, errSessionClaimStoreReadOnly) {
			if isFree && self.standReadOnly(start, version) {
				return sessionHeld, nil
			}
			// another device had the session, whose holder can't renew there either, so its unchanged claim shows no lapse
			self.claims.forget(self.claim.RunId)
			return sessionUnproved, err
		}
		standing, cause := self.judge(operation, answers, err)
		if !isFirst || standing != sessionUnproved || operation.Err() != nil {
			return standing, cause
		}
		// the version may have moved between the two: the next read says by whom
		if !evsCreationConflict(err) {
			return standing, cause
		}
		answers.forget()
	}
}

// The first claim of an own run, before it starts. No answer lets it begin offline; an answer that isn't the claim refuses it.
func (self *harnessSessionLease) first(ctx context.Context, claim sessionClaim) error {
	self.enter(claim)
	self.proof, self.endProof = context.WithCancel(self.ctx)
	self.endProof()
	standing, cause := sessionOffline, error(nil)
	if !self.claims.silence.lasts(self.claims.clock.Now()) {
		// else a step of this start waited already, and the lease asks by itself (keep)
		standing, cause = self.take(ctx, self.claims.settings.SessionClaimOfflineAfter, false)
	}
	standing, cause = self.noted(ctx, standing, cause)
	var held *SessionClaimHeldError
	var moved *SessionMovedError
	switch {
	case errors.As(cause, &held):
		self.cancel()
		return held
	case errors.As(cause, &moved):
		self.cancel()
		return moved
	case standing == sessionHeld || standing == sessionOffline:
		return nil
	}
	self.cancel()
	return sessionStopped(standing, cause)
}

// Why a turn stops, in words for the person.
func sessionStopped(standing sessionStanding, cause error) error {
	switch {
	case standing == sessionLost && (errors.Is(cause, ErrSessionMoved) || errors.Is(cause, ErrSessionClaimHeld)):
		// with who has it, for fatalEnd
		return &sessionClaimError{cause: cause}
	case standing == sessionLost || errors.Is(cause, context.Canceled) || errors.Is(cause, context.DeadlineExceeded):
		return ErrSessionClaimUnavailable
	case storeConnectionUnsafe(cause):
		return ErrSessionConnectionUnsafe
	case errors.Is(cause, errSessionClaimStoreReadOnly):
		return errSessionClaimStoreReadOnly
	case recordVaultInTheMaking(cause):
		// for startIn, which waits for the vault
		return &sessionClaimError{kind: ErrSessionUnconfirmed, cause: cause}
	}
	return ErrSessionUnconfirmed
}

// The stop reason of a run that a fatal error ended.
func harnessSessionStop(err error) string {
	switch {
	case errors.Is(err, ErrSessionMoved):
		return HarnessStopSessionMoved
	case errors.Is(err, ErrSessionClaimHeld):
		return HarnessStopSessionHeld
	case errors.Is(err, ErrSessionConnectionUnsafe):
		return HarnessStopConnectionUnsafe
	case errors.Is(err, ErrSessionUnconfirmed), errors.Is(err, errAgentCardUnconfirmed):
		return HarnessStopSessionUnconfirmed
	case errors.Is(err, ErrAgentCardRefused):
		return HarnessStopAgentRefused
	case errors.Is(err, ErrSessionNotAsked):
		return HarnessStopSessionNotAsked
	}
	return HarnessStopError
}

// Keeps what a look or a claim said, and does what follows from it. A caller that gave up learned nothing. Where the claim was given up
// since it was looked at, that stands, and the answer says so.
func (self *harnessSessionLease) noted(ctx context.Context, standing sessionStanding, cause error) (sessionStanding, error) {
	if standing != sessionHeld && standing != sessionLost && ctx.Err() != nil {
		return sessionUnproved, &sessionClaimError{cause: ctx.Err()}
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if standing == sessionHeld && self.standing == sessionResting && self.proof.Err() != nil {
			standing = sessionResting
		}
		self.askedAt = self.claims.clock.Now()
		self.isLate = errors.Is(cause, errStoreLate)
		if standing == sessionHeld {
			self.heldAt = self.askedAt
		}
		if standing != sessionHeld {
			self.endProof()
		}
		if standing == sessionLost {
			self.loseWithLock(cause)
		}
		if self.standing != standing {
			self.standing = standing
			close(self.changed)
			self.changed = make(chan struct{})
		}
	}()
	switch standing {
	case sessionOffline:
		if cause != nil {
			// the settings' reads (models_member_held.go) then don't wait either, until the lease has asked again
			settings := self.claims.settings
			self.claims.silence.begin(self.claims.clock.Now(), settings.SessionClaimAskAgainAfter+settings.SessionClaimTimeout+settings.SessionClaimOfflineAfter)
		}
	case sessionLost:
		if late := self.lateCard(); late.isOpen() && self.isRevoked(self.claim.Holder) {
			late.refuse(errAgentCardDeviceLeft)
		}
		self.cancel()
	default:
		self.claims.silence.end()
	}
	select {
	case self.asked <- struct{}{}:
	default:
	}
	return standing, cause
}

// See the file header. Once nothing answered, the lease asks again by itself (keep), and until then no step waits for it.
func (self *harnessSessionLease) check(ctx context.Context, limit time.Duration) (sessionStanding, error) {
	if self.ctx.Err() != nil {
		return sessionLost, self.loss()
	}
	if ctx.Err() != nil {
		return sessionUnproved, &sessionClaimError{cause: ctx.Err()}
	}
	isOffline := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		// a device that slept meanwhile asks at once
		now, settings := self.claims.clock.Now(), self.claims.settings
		return self.standing == sessionOffline &&
			!sessionLeaseElapsed(self.askedAt, now, self.askedAt.Add(2*settings.SessionClaimAskAgainAfter+settings.SessionClaimTimeout))
	}()
	if isOffline {
		return sessionOffline, nil
	}
	self.touch()
	if self.live() {
		standing, cause := self.look(ctx, limit)
		if standing != sessionResting {
			standing, cause = self.noted(ctx, standing, cause)
		}
		if standing != sessionResting {
			return standing, cause
		}
	}
	standing, cause := self.take(ctx, limit, false)
	return self.noted(ctx, standing, cause)
}

// Whether a turn may take its next step: a model call, a tool call. The error says why it may not, in words for the person.
func (self *harnessSessionLease) work(ctx context.Context) error {
	if self == nil {
		return nil
	}
	if !self.goesOn {
		if !self.holds() {
			return ErrSessionClaimUnavailable
		}
		return nil
	}
	standing, cause := self.check(ctx, self.claims.settings.SessionClaimOfflineAfter)
	if standing == sessionOffline && self.isUnasked() {
		return ErrSessionNotAsked
	}
	switch standing {
	case sessionHeld:
		return self.cardWorks(ctx)
	case sessionOffline:
		return nil
	}
	return sessionStopped(standing, cause)
}

// Whether the session may still be worked on, with nothing asked: an own one until it is lost, any other while its claim is proved.
func (self *harnessSessionLease) open() bool {
	if self == nil {
		return true
	}
	if self.goesOn {
		return self.ctx.Err() == nil
	}
	return self.live()
}

// Ends when the claim is no longer proved. A claim that is proved again has another one.
func (self *harnessSessionLease) proved() context.Context {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.proof
}

// Waits for the claim, until which an outward action does not run. False where the session is lost, at until, zero for no end, and once
// ctx ends.
func (self *harnessSessionLease) awaitHeld(ctx context.Context, until time.Time) bool {
	late := make(chan struct{})
	if !until.IsZero() {
		stop := ClockAfterFuncAt(self.claims.clock, until, func() { close(late) })
		defer stop()
	}
	for {
		self.stateLock.Lock()
		changed := self.changed
		self.stateLock.Unlock()
		if self.verify(ctx) {
			return true
		}
		select {
		case <-changed:
		case <-late:
			return false
		case <-ctx.Done():
			return false
		case <-self.ctx.Done():
			return false
		}
	}
}

// Renews the claim of an own session, asks for it while it isn't proved, and gives it up where nothing works in the session, until the
// session is lost or closed.
func (self *harnessSessionLease) keep() {
	defer close(self.done)
	defer self.cancel()
	settings := self.claims.settings
	for {
		self.stateLock.Lock()
		next := self.start.Add(settings.SessionClaimRenewAfter)
		if self.standing != sessionHeld {
			next = self.askedAt.Add(settings.SessionClaimAskAgainAfter)
			if self.isLate {
				// a slow answer is waited for longer here than a turn waits for it
				next = self.askedAt
			}
		}
		// the term ended while the device slept (checkTerm): another device may have the session, and what is under way here goes on
		// until the store says so
		isOver := self.standing == sessionHeld && self.proof.Err() != nil
		if isOver {
			next = self.claims.clock.Now()
		}
		restAt, mayRest := self.restAtWithLock()
		if mayRest = mayRest && !isOver && restAt.Before(next); mayRest {
			next = restAt
		}
		isResting := self.standing == sessionResting
		self.stateLock.Unlock()
		var due <-chan time.Time
		if !isResting {
			due = ClockAfterAt(self.claims.clock, next)
		}
		select {
		case <-self.ctx.Done():
			return
		case <-self.vault.swapped:
			return
		case <-self.asked:
			continue
		case <-due:
		}
		if mayRest {
			if self.isUnusedSince(restAt) {
				self.rest(self.ctx)
			}
			continue
		}
		standing, cause := self.take(self.ctx, settings.SessionClaimTimeout, true)
		if self.ctx.Err() != nil {
			return
		}
		self.noted(self.ctx, standing, cause)
		self.stateLock.Lock()
		self.isLate = false
		self.stateLock.Unlock()
	}
}

// Whether an outward action may run now. It needs the claim and the agent's card: a slow answer is waited for, an absence is not. Any
// other lease was looked at before the call that the action is of, and ends with its proof.
func (self *harnessSessionLease) admitsAction(ctx context.Context) bool {
	if self.actsNow() {
		return true
	}
	self.stateLock.Lock()
	isAway := self.standing == sessionOffline && !self.isLate
	self.stateLock.Unlock()
	until := self.claims.clock.Now().Add(self.claims.settings.SessionClaimTimeout)
	return !isAway && self.awaitHeld(ctx, until) && self.awaitCard(ctx, until, false) == nil
}

// Whether nothing is missing for an outward action as far as this device knows.
func (self *harnessSessionLease) actsNow() bool {
	return self == nil || !self.goesOn || self.live() && !self.lateCard().isOpen()
}

// Since when nothing says that this device has the session, where only silence does, so that the person can be asked (HarnessRun.actsAway).
// Not for a session that was opened again and that no store was asked about yet: another device may have it.
func (self *harnessSessionLease) offlineSince() (heldAt time.Time, isOffline bool) {
	if self == nil || !self.goesOn || self.ctx.Err() != nil {
		return time.Time{}, false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.heldAt, self.standing == sessionOffline && !(self.resumes && self.isUnaskedWithLock())
}

// Waits for the claim before an approved call that parked is made again, as a wait of its own row that the run shows. It holds no
// other call up, and no key. False where the claim isn't proved by the approval's end. An approval that needs no claim waits for none.
func (self *harnessAgent) awaitSession(ctx context.Context, entry *harnessParkedCall) bool {
	if entry.view.ApprovalId == (Id{}) || self.lease.actsNow() || self.run.actsAway(entry.view.ApprovalId) {
		return true
	}
	waiting, cancel := context.WithCancel(ctx)
	defer cancel()
	held := make(chan struct{})
	isHeld := false
	go func() {
		defer close(held)
		isHeld = self.lease.awaitHeld(waiting, entry.view.Expires) && self.lease.awaitCard(waiting, entry.view.Expires, true) == nil
	}()
	err := self.harness.Wait(ctx, &HarnessWait{Row: "K-144", Cause: HarnessWaitStore, Holds: HarnessWaitHoldsCall,
		On: "the network, to check that this session is still on this device", Deadline: entry.view.Expires,
		RunId: entry.view.RunId, AgentId: entry.view.AgentId, CallId: entry.toolCall.Id}, held, nil)
	return err == nil && isHeld
}

// Whether a parked call may be made again, and why not. One that waited for an approval is an outward action, which needs the claim.
// Any other goes on as the turn does.
func (self *harnessAgent) sessionResumes(ctx context.Context, entry *harnessParkedCall) error {
	switch {
	case self.lease == nil:
		return nil
	case self.lease.goesOn && entry.view.ApprovalId == (Id{}):
		return self.lease.work(ctx)
	case self.run.actsAway(entry.view.ApprovalId):
		return nil
	case self.sessionHeld(ctx) && !self.lease.lateCard().isOpen():
		return nil
	}
	return ErrSessionActionWaits
}

// Whether the agent is still told what became of a parked call. An own session's next step looks at the claim itself.
func (self *harnessAgent) sessionHears(ctx context.Context) bool {
	if self.lease == nil || self.lease.goesOn {
		return self.lease.open()
	}
	return self.sessionHeld(ctx)
}
