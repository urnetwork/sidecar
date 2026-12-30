//go:build !ios_extension && !sidecar_http

// An agent that works before its card is written (DESIGN-COMPUTE 7.10, 20.5).
//
// An agent registers as it starts: its card gives it the name that the person's other devices and other agents know it by. On the device
// that the person works on, a session with a model of that device begins all the same while the store gives no answer. Any answer that isn't
// the registration refuses the start as ever, and so does a remote model.
//
//	begin    under the name that was asked for and the agent that this device keeps for that name. Nothing says yet whether the name is free
//	wait     what needs the card waits, or says why it can't be done: messages to and from other agents, the status, a child on another
//	         device, a remote model, the session's rest, and every outward action, which needs the claim too (harness_session_standing.go)
//	write    once the claim is held, by one worker. A try whose answer was lost finds the card that it wrote, so there is one card. Where
//	         another agent has the name by then, this one gets the next, and its model is told once
//	refused  the session ends and says why. The device keeps the transcript, and nothing that waited is sent
//
// The run's record on this device has no card id until then, so a process that starts in between goes on with it.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// What the agent asked for needs its card.
	ErrAgentCardPending = errors.New("this chat's agent isn't registered in your network yet, which happens by itself once the network answers")
	// The network's word against the card, which ends the session.
	ErrAgentCardRefused = errors.New("your network didn't take this chat's agent, so the chat ends here and nothing that waited was sent")
	// The network answered, and the answer isn't the card. The next step asks again.
	errAgentCardUnconfirmed = errors.New("your network answered and didn't register this chat's agent")
	// The person ended the agent of the name on this device before its card was written.
	errAgentCardEnded = errors.New("the agent was ended on this device")
	// The device lost the vault that the session is in.
	errAgentCardDeviceLeft = errors.New("this device isn't in the network any more")
)

// A HarnessSkill whose agents may begin before they are registered.
type harnessLateSkill interface {
	// Names the agent by what this device knows, asking nobody: registration gets the agent that its charges go by, and no card.
	registerHere(registration *HarnessAgentRegistration) (string, error)
	// Registers the agent that registerHere named, whose name registration gives.
	registerLate(ctx context.Context, registration *HarnessAgentRegistration) (string, error)
}

// What a session's agent is known by.
type harnessAgentCard struct {
	name string
	// zero while no card stands
	cardId         Id
	billingAgentId *Id
}

// The card of an agent that began before it was written. The session's lease has it, which the agent and its run share. A nil one is the
// card of an agent that registered as it started. Safe for concurrent use.
type harnessLateCard struct {
	skill        harnessLateSkill
	registration HarnessAgentRegistration
	// a step wants another try now
	asked chan struct{}

	stateLock sync.Mutex
	card      harnessAgentCard
	// the last try's answer that is neither the card nor its refusal, nil after silence
	unconfirmed error
	refused     error
	isTold      bool
	// closed and made anew with each change of the above
	changed chan struct{}
	// a step waited since the claim was held, so the next ones don't
	isWaited bool
	// what the model is told of its name, "" for nothing
	note string
}

// The open card of registration, whose name is the one that the agent began with.
func newHarnessLateCard(skill harnessLateSkill, registration *HarnessAgentRegistration, name string) *harnessLateCard {
	late := &harnessLateCard{skill: skill, registration: *registration, asked: make(chan struct{}, 1), changed: make(chan struct{}),
		card: harnessAgentCard{name: name, billingAgentId: registration.billingAgentId}}
	late.registration.Name = name
	return late
}

// The lease's card, nil for an agent that registered as it started.
func (self *harnessSessionLease) lateCard() *harnessLateCard {
	if self == nil {
		return nil
	}
	return self.agentCard.Load()
}

// The card as it stands.
func (self *harnessLateCard) current() harnessAgentCard {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.card
}

// Whether the card is still to be written. One that was refused never is.
func (self *harnessLateCard) isOpen() bool {
	return self != nil && self.current().cardId == (Id{})
}

// Why the network didn't take the card, nil while it hasn't said so.
func (self *harnessLateCard) refusal() error {
	if self == nil {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.refused
}

// Whether this caller is the first to tell of the refusal.
func (self *harnessLateCard) tell() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	isFirst := !self.isTold
	self.isTold = true
	return isFirst
}

// Changes the card's state and wakes who waits for it.
func (self *harnessLateCard) change(set func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	set()
	close(self.changed)
	self.changed = make(chan struct{})
}

// Has the worker try now.
func (self *harnessLateCard) ask() {
	select {
	case self.asked <- struct{}{}:
	default:
	}
}

// Notes that the network doesn't take the card.
func (self *harnessLateCard) refuse(cause error) {
	self.change(func() {
		if self.refused == nil && self.card.cardId == (Id{}) {
			self.refused = fmt.Errorf("%w: %w", ErrAgentCardRefused, cause)
		}
	})
}

// Takes the written card.
func (self *harnessLateCard) settle(name string, registration *HarnessAgentRegistration) {
	self.change(func() {
		if name != self.card.name {
			self.note = fmt.Sprintf("[sidecar] Another agent has the name %s. Other agents know you as %s from now on.", self.card.name, name)
		}
		self.card = harnessAgentCard{name: name, cardId: registration.statusCardId, billingAgentId: registration.billingAgentId}
		self.unconfirmed = nil
	})
}

// Waits for the card, until late ends. Nil once it stands; else the refusal, the answer that wasn't the card, or ErrAgentCardPending. A
// patient caller waits such an answer out.
func (self *harnessLateCard) await(ctx context.Context, late <-chan struct{}, isPatient bool) error {
	self.stateLock.Lock()
	hadAnswer := self.unconfirmed != nil
	self.stateLock.Unlock()
	// what the network said last may be over by now
	self.ask()
	for {
		self.stateLock.Lock()
		changed, isWritten, refused, unconfirmed := self.changed, self.card.cardId != (Id{}), self.refused, self.unconfirmed
		self.stateLock.Unlock()
		switch {
		case isWritten:
			return nil
		case refused != nil:
			return refused
		case unconfirmed != nil && !hadAnswer && !isPatient:
			return unconfirmed
		}
		select {
		case <-changed:
			// the try that was asked for has ended
			hadAnswer = false
		case <-late:
			if unconfirmed != nil {
				return unconfirmed
			}
			return ErrAgentCardPending
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Whether a step on this device may go on under a claim that is held: the card is waited for once, as long as the claim itself is, and an
// answer that isn't the card stops the step.
func (self *harnessSessionLease) cardWorks(ctx context.Context) error {
	late := self.lateCard()
	if !late.isOpen() {
		return nil
	}
	late.stateLock.Lock()
	isWaited := late.isWaited && late.unconfirmed == nil && late.refused == nil
	late.stateLock.Unlock()
	if isWaited {
		return nil
	}
	err := self.awaitCard(ctx, self.claims.clock.Now().Add(self.claims.settings.SessionClaimOfflineAfter), false)
	if errors.Is(err, ErrAgentCardPending) {
		late.stateLock.Lock()
		defer late.stateLock.Unlock()
		late.isWaited = true
		return nil
	}
	return err
}

// Waits for the card until a time, zero for no end; nil at once where the agent has one.
func (self *harnessSessionLease) awaitCard(ctx context.Context, until time.Time, isPatient bool) error {
	late := self.lateCard()
	if !late.isOpen() {
		return nil
	}
	over := make(chan struct{})
	if !until.IsZero() {
		stop := ClockAfterFuncAt(self.claims.clock, until, func() { close(over) })
		defer stop()
	}
	return late.await(ctx, over, isPatient)
}

// Whether err is the network's last word on a card. A limit, a busy service, a writer that came between and a token that ran out are not:
// the session waits with those.
func harnessCardRefused(err error) bool {
	if errors.Is(err, errAgentCardEnded) || errors.Is(err, ErrAgentReposOff) || errors.Is(err, ErrAgentNameTaken) || configStatementRefused(err) {
		return true
	}
	refusal, ok := EvsErrorOf(err)
	return ok && refusal.Status == http.StatusForbidden && refusal.Code == protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE
}

// Registers an agent that starts. Where mayWait and the store gives no answer, it begins without a card.
func (self *Harness) registerAgent(ctx context.Context, lease *harnessSessionLease, parent *harnessAgent, registration *HarnessAgentRegistration, mayWait bool) (string, error) {
	skill, canWait := self.skill.(harnessLateSkill)
	// a card that names a parent follows the parent's
	isAfterParent := parent != nil && parent.lease.lateCard().isOpen()
	if !mayWait || !canWait || lease == nil || !lease.goesOn {
		if isAfterParent {
			return "", ErrAgentCardPending
		}
		return self.skill.Register(ctx, registration)
	}
	if !lease.isOffline() && !isAfterParent {
		asked, answers := withStoreAnswers(ctx)
		name, err := self.skill.Register(asked, registration)
		if err == nil || ctx.Err() != nil || !storeWasSilent(asked, answers, err) {
			return name, err
		}
	}
	name, err := skill.registerHere(registration)
	if err != nil {
		return "", err
	}
	lease.agentCard.Store(newHarnessLateCard(skill, registration, name))
	return name, nil
}

// Whether the last look at the claim got no answer.
func (self *harnessSessionLease) isOffline() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.standing == sessionOffline
}

// The card of a run that is reopened, where its record says that none was written.
func (self *Harness) reopenCard(open *harnessOpenRun, lease *harnessSessionLease, model string) {
	skill, canWait := self.skill.(harnessLateSkill)
	if !canWait || lease == nil || !lease.goesOn || open.StatusCardId != (Id{}) || open.BillingAgentId == nil {
		return
	}
	lease.agentCard.Store(newHarnessLateCard(skill, &HarnessAgentRegistration{AgentId: open.AgentId, RunId: open.RunId, Name: open.Name, Model: model,
		Profile: open.Profile, Parent: open.Parent, Program: harnessProgramCopy(open.Program), billingAgentId: open.BillingAgentId}, open.Name))
}

// The name that the agent has now.
func (self *harnessAgent) cardName() string {
	if late := self.lease.lateCard(); late != nil {
		return late.current().name
	}
	return self.name
}

// The agent's card, zero while none stands.
func (self *harnessAgent) cardId() Id {
	if late := self.lease.lateCard(); late != nil {
		return late.current().cardId
	}
	return self.statusCardId
}

// The signed agent that the run's charges go by, nil for none.
func (self *HarnessRun) billedAgentId() *Id {
	if late := self.lease.lateCard(); late != nil {
		return late.current().billingAgentId
	}
	return self.billingAgentId
}

// Whether the run's agent still has no card.
func (self *HarnessRun) awaitsCard() bool {
	return self != nil && self.lease.lateCard().isOpen()
}

// Has the card of an agent that began without one written, by a worker that ends with the agent.
func (self *harnessAgent) writeLateCard() {
	late := self.lease.lateCard()
	if !late.isOpen() {
		return
	}
	isStarted := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return false
		}
		self.parkedWorkers.Add(1)
		return true
	}()
	if !isStarted {
		return
	}
	go func() {
		defer self.parkedWorkers.Done()
		for self.lifeCtx.Err() == nil {
			self.lease.stateLock.Lock()
			changed := self.lease.changed
			self.lease.stateLock.Unlock()
			asked := late.asked
			if self.lease.live() {
				if self.tryLateCard(late) {
					return
				}
				changed = nil
			} else {
				// the claim comes first: without it another device may have the session
				asked = nil
			}
			select {
			case <-changed:
			case <-asked:
			case <-ClockAfterAt(self.harness.clock, self.harness.clock.Now().Add(self.harness.settings.SessionClaimAskAgainAfter)):
			case <-self.lifeCtx.Done():
			}
		}
	}()
}

// Asks for the card once. True once it stands or never will.
func (self *harnessAgent) tryLateCard(late *harnessLateCard) bool {
	registration := late.registration
	if parent := self.parent; parent != nil {
		if !parent.lease.lateCard().isOpen() {
			registration.parentName = AgentName(parent.cardName())
		} else if !parent.isClosed() {
			return false
		}
	}
	if registration.takeName != nil {
		registration.takeName = self.harness.takeLate(self, &registration)
		defer self.harness.leaveName(&registration)
	}
	ctx, answers := withStoreAnswers(self.lifeCtx)
	name, err := late.skill.registerLate(ctx, &registration)
	switch {
	case err == nil:
		late.settle(name, &registration)
		self.cardWritten()
		return true
	case self.lifeCtx.Err() != nil:
		return true
	case self.lease.isRevoked(self.lease.claim.Holder):
		self.refuseCard(late, errAgentCardDeviceLeft)
		return true
	case harnessCardRefused(err):
		self.refuseCard(late, err)
		return true
	case storeWasSilent(ctx, answers, err):
		late.change(func() { late.unconfirmed = nil })
	default:
		self.harness.log.Warningf("[harness]an agent that began without a network has no card yet: %v", err)
		late.change(func() { late.unconfirmed = fmt.Errorf("%w: %w", errAgentCardUnconfirmed, err) })
	}
	return false
}

// Ends the session of an agent whose card the network doesn't take. The lease's end closes the agent, which says why.
func (self *harnessAgent) refuseCard(late *harnessLateCard, cause error) {
	late.refuse(cause)
	self.lease.cancel()
}

// What follows once the card stands: the record names it, and what waited for it goes on.
func (self *harnessAgent) cardWritten() {
	pending := func() *ProgramPromptStart {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.promptProgram == nil || self.promptProgram.start == nil {
			return nil
		}
		// the program names the agent as it registered
		start := *self.promptProgram.start
		start.Entry.Name = self.cardName()
		self.promptProgram.start = &start
		return &start
	}()
	self.harness.openRunCardUpdate(self)
	self.recordPromptProgram(self.lifeCtx, pending)
	self.nameWorkspace()
	agentsHarnessTurnHook.cardWritten(self.id, self.cardId())
	self.workActivityChanged()
	self.harness.takeUntaken(self.lifeCtx, self)
	self.workProgressChanged()
}

// Records the card with the agent's open run.
func (self *Harness) openRunCardUpdate(agent *harnessAgent) {
	store, ok := self.openRuns.(interface {
		cardUpdate(runId Id, card harnessAgentCard) error
	})
	if !ok {
		return
	}
	if err := store.cardUpdate(agent.run.Id(), agent.lease.lateCard().current()); err != nil {
		// the next start asks for the card again and finds it
		self.log.Warningf("[harness]an open run's card was not recorded: %v", err)
	}
}

// Tells the model, once, that it has another name than it began with.
func (self *harnessAgent) tellCard(ctx context.Context, messages *[]*HarnessPiMessage) error {
	late := self.lease.lateCard()
	if late == nil {
		return nil
	}
	late.stateLock.Lock()
	note := late.note
	late.stateLock.Unlock()
	if note == "" {
		return nil
	}
	if err := self.steerAmplifier(ctx, nil, note, messages); err != nil {
		return err
	}
	late.stateLock.Lock()
	defer late.stateLock.Unlock()
	late.note = ""
	return nil
}

// The end of a run whose agent the network didn't take, nil for any other.
func (self *harnessAgent) cardEnd() *harnessRunEnd {
	refused := self.lease.lateCard().refusal()
	if refused == nil {
		return nil
	}
	return &harnessRunEnd{stopReason: HarnessStopAgentRefused, errorMessage: refused.Error(), cause: refused}
}

// Tells whoever watches a session that ends with its card's refusal, where no run of it did.
func (self *harnessAgent) tellCardRefused() {
	end := self.cardEnd()
	if end == nil || !self.lease.lateCard().tell() {
		return
	}
	event := NewHarnessAgentSettledEvent(false, end.stopReason)
	event.SetField("errorMessage", end.errorMessage)
	self.emit(event)
}
