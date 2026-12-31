//go:build !ios_extension && !sidecar_http

// The outward-action gate as a Harness run uses it (DESIGN-COMPUTE §7.8, I-8, I-9, DESIGN §5.4, §16.6): an O tool's
// before-hook calls HarnessRun.Authorize, which builds the action with the run's and agent's binding
// (NewSidecarAction) and presents it to Sidecar.Authorize. While the gate waits for a person (*ApprovalPendingError)
// the run emits approval_pending, with the action's canonical text as the daemon built it and the evidence a decision
// may carry, then waits on the requester's inbox for that approval with no polling: each change of the approval wakes
// it, and it presents the action to the gate again, so the decision is spent by the gate, its use reserved before the
// effect runs, never taken as spent here. A decision the gate does not count (a harness prompt in a tainted run, where
// I-9 asks a person on another approval-capable device or a presence key) leaves the action waiting for the next. It
// emits approval_resolved once the gate passes or a person refuses.
//
// A decision the device's safety classifier made, channel auto (§27.9), shows as the note "approved automatically by
// this device's check", never as the person's approval. Which channels count, and when the classifier may decide
// first (kinds 23-27 in their tainted cases, §7.8's last bullet), is the gate's and SAFE's: this file presents and
// waits.
//
// While the store is silent the run has no claim: the action then waits for it (harness_session_standing.go), but for one that the person
// approves on this device since (actsAway). So they are asked whatever a grant or that check would say, and once the claim is there again
// what waits is judged anew.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The gate refused the action: a person denied or cancelled it, or it expired before a decision.
	ErrHarnessApprovalRefused = errors.New("the outward action was refused")
	// The action waits for a person, and this Harness has no approvals to wait on.
	ErrHarnessApprovalUnavailable = errors.New("no approvals are wired to wait on")
)

// §5.4's gate: Sidecar.Authorize.
type HarnessGate interface {
	Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error
}

var _ HarnessGate = (*Sidecar)(nil)

// The requester's approvals as a waiting action watches them: the installed §16.6 gate's inbox and ledger.
type HarnessApprovals interface {
	// Calls callback with each approval whose state changes from now on; the answer removes it.
	AddUpdateCallback(callback ApprovalUpdateFunction) func()
	// Where one approval stands.
	Status(approvalId Id) (*ApprovalStatus, error)
	// What an approver's device shows of the request: the daemon-built action, never the agent's words as the action.
	Render(approvalId Id) (*ApprovalRender, error)
	// Takes back what an agent of a run still asks for, or one request of it, so that no later decision can be spent on it.
	// person where a person's own act did it: its approvers then hear of it (record_approval_withdraw.go).
	WithdrawRun(runId Id, agentId Id, person bool) error
	Withdraw(runId Id, agentId Id, approvalId Id, person bool) error
	// Signs, as this device of the person's, the cancels of what another device of theirs asked for. Nothing is filed
	// until the function it answers is called. See ApprovalApprover.CancelAsked.
	CancelAsked(ctx context.Context, asked *ApprovalAsked, origin SidecarActOrigin) (func(ctx context.Context) error, error)
}

// SAFE's record of an automatic decision (§27.9's auto_verdict): why the device's check let the action go ahead, and
// its score.
type HarnessAutoVerdicts interface {
	Verdict(approvalId Id) (*HarnessAutoVerdict, error)
}

// What a tool's before-hook asks the gate for: the action the daemon built (NewCanonicalAction, never the agent's
// words), its risks, what binds it on this device, and its effect, which the gate runs once its use is reserved.
type HarnessAuthorizeRequest struct {
	mailOrigin harnessMailOrigin
	// The kind the tool means to take, which the action must be.
	Kind   SidecarActionKind
	Action *StoredCanonicalAction
	// The policy's and the daemon classifier's risk, and what the agent asked, which may only raise it.
	PolicyRisk     SidecarRisk
	AgentAskedRisk SidecarRisk
	Detail         *SidecarActionDetail
	Uses           uint32
	Template       []byte
	// The agent's own words about the action, shown to an approver as untrusted text.
	Summary string
	// See SidecarAction.SessionYes: with it, Authorize answers ErrApprovalSessionYes once the person said yes for the
	// session, to another action's request that this one waited on too. The caller then builds the action without asking.
	SessionYes ApprovalSessionYes
	// Required: the effect the gate runs.
	Effect SidecarEffect
}

// The channel's name, as record.proto's enum names it.
func harnessApprovalChannelName(channel protocol.ApprovalChannel) string {
	switch channel {
	case protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE:
		return "device"
	case protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE:
		return "presence"
	case ApprovalChannelUnlock:
		return "unlock"
	case protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS:
		return "harness"
	case protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO:
		return "auto"
	case protocol.ApprovalChannel_APPROVAL_CHANNEL_STANDING:
		return "standing"
	}
	return "unknown"
}

// The evidence a decision for this run may come by, which a view shows beside the request: device and presence
// always, a harness prompt only in an untainted run (I-9; owner decision 142). Which one counts is the gate's.
func (self *HarnessRun) evidenceWanted() []string {
	if self.Tainted() {
		return []string{"device", "presence"}
	}
	return []string{"device", "presence", "harness"}
}

// Presents request's action to the gate from a tool's before-hook and waits for a person where it must, as the file
// header says. Answers the effect's outcome once the gate passed, ErrHarnessApprovalRefused where a person refused
// or the request expired, ctx's error where the run stopped waiting, or the gate's own refusal.
func (self *HarnessRun) Authorize(ctx context.Context, request *HarnessAuthorizeRequest) (*SidecarOutcome, error) {
	if call, ok := HarnessCallFromContext(ctx); ok && call.agent != nil && call.run == self && request != nil {
		// These tools prepare a single batch or request inside Execute. Repeating
		// preflight rebuilds the canonical action before anything leaves.
		switch request.Kind {
		case SidecarActionServiceWrite, SidecarActionCalendarWrite, SidecarActionGitRepositoryUse, SidecarActionGitPush,
			SidecarActionGivenFolderChange, SidecarActionRepositoryCreate:
			outcome, err := self.authorize(ctx, request, call)
			var parked *harnessParkedError
			if errors.As(err, &parked) {
				call.parkedRequest = parked
			}
			return outcome, err
		}
	}
	return self.authorize(ctx, request, nil)
}

// The native tool loop tracks only the intervals in which this call actually waits. A pending card that does not
// hold the loop, such as support outbox mail, is not itself evidence of inactivity. loopCall is the loop's call whose
// before-hook presents the action, nil for a tool's own Authorize: one the loop may park (harness_wait_park.go) answers
// *harnessParkedError once the action waits for a person, rather than holding its agent (§34.6, D-PAR-2).
func (self *HarnessRun) authorize(ctx context.Context, request *HarnessAuthorizeRequest, loopCall *HarnessCall) (*SidecarOutcome, error) {
	if call, ok := HarnessCallFromContext(ctx); ok {
		// A tool cannot bypass its reviewed preview by authorizing a second action from Execute.
		if call.reviewRequired && loopCall == nil {
			return nil, ErrHarnessReviewBlocked
		}
		// a tool's own Authorize from its Execute: the call's result records an approval's outcome (harness_context_edit.go)
		call.gated.Store(true)
	}
	var approvalWait func(bool)
	if loopCall != nil {
		approvalWait = loopCall.approvalWait
	}
	if request == nil || request.Action == nil || request.Action.Action == nil || request.Effect == nil {
		return nil, ErrSidecarActionInvalid
	}
	if SidecarActionKind(request.Action.Action.GetKind()) != request.Kind {
		return nil, fmt.Errorf("%w: kind %d asked for an action of kind %d", ErrSidecarActionInvalid, request.Kind,
			request.Action.Action.GetKind())
	}
	if self.gate == nil {
		return nil, ErrSidecarGateDenied
	}
	runId, agentId := self.runId, self.agentId
	originRun, originAgent := self.commandOrigin()
	action, err := NewSidecarAction(request.Action, request.PolicyRisk, request.AgentAskedRisk, originRun, originAgent)
	if err != nil {
		return nil, err
	}
	call := loopCall
	if inner, ok := HarnessCallFromContext(ctx); call == nil && ok && inner.run == self {
		call = inner
	}
	payloadSha256 := request.Action.PayloadSha256()
	step := self.actStep(action, payloadSha256[:], call)
	action.readerTarget = self.readerTarget(request.Action.Action)
	action.Detail = request.Detail
	action.Uses = request.Uses
	action.Template = request.Template
	action.Summary = request.Summary
	action.SessionYes = request.SessionYes
	action.Effect = request.Effect

	// every change of any approval wakes the wait, which reads its own approval again; subscribed before the first
	// presentation, and coalesced, so a change is never lost: a signal is dropped only while one is already waiting
	changed := make(chan struct{}, 1)
	removeCallback := func() {}
	if self.approvals != nil {
		removeCallback = self.approvals.AddUpdateCallback(func(approvalId Id) {
			select {
			case changed <- struct{}{}:
			default:
			}
		})
	}
	defer removeCallback()
	// so does the end of what isn't known about a device that was away
	defer self.openActs.addCallback(func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	})()

	waiting := false
	setWaiting := func(next bool) {
		if approvalWait != nil && next != waiting {
			waiting = next
			approvalWait(waiting)
		}
	}
	defer setWaiting(false)

	announcedIds := []Id{}
	if loopCall != nil {
		// a parked call made again announced its approval when it parked
		announcedIds = append(announcedIds, loopCall.announcedApprovals...)
	}
	// the approval's status read just before the latest presentation, nil before one is known
	var presentedWith *ApprovalStatus
	resumeWork := func() {}
	defer func() { resumeWork() }()
	for {
		resumeWork()
		if err := self.callStopped(ctx); err != nil {
			// it asks for nothing more
			self.emitLeft(announcedIds)
			return nil, err
		}
		// without the claim the person alone lets the action go (actsAway), and only silence has them asked
		isAway := !self.lease.admitsAction(ctx)
		if isAway && !self.asksAway() {
			self.emitLeft(announcedIds)
			return nil, ErrSessionActionWaits
		}
		isHeldBack := atomic.Bool{}
		action.mayRetry = func(approvalId Id) bool {
			mayAct := !isAway || self.lease.actsNow() || self.actsAway(approvalId)
			if !mayAct {
				isHeldBack.Store(true)
			}
			return mayAct
		}
		action.mayReserve = func(approvalId Id) bool {
			// the mark comes last, right before the effect
			return action.mayRetry(approvalId) && (call == nil || call.mayReserve(approvalId)) && step.begin(ctx, approvalId)
		}
		actVersion := self.openActs.judgedVersion()
		action.earlier = step.look(ctx)
		action.asksPerson = step.asksPerson || isAway
		if step.isDone() {
			return nil, step.alreadyDone(ctx, announcedIds)
		}
		err := self.gate.Authorize(ctx, action, nil)
		step.end(ctx, action.Outcome)
		pending := &ApprovalPendingError{}
		if !errors.As(err, &pending) {
			if err != nil && isHeldBack.Load() {
				self.emitLeft(announcedIds)
				return nil, ErrSessionActionWaits
			}
			if err == nil {
				call.noteUse(action.Outcome)
				self.emitGateDecisions(action.Outcome, announcedIds)
			} else if self.emitApprovalGateRefusals(err, announcedIds) {
				err = fmt.Errorf("%w: %w", ErrHarnessApprovalRefused, err)
			} else if errors.Is(err, errApprovalInputOwed) {
				// the person decided the card: what the call lacks now is asked for elsewhere, or was refused
				self.emitGateDecisions(nil, announcedIds)
			} else {
				self.emitLeft(announcedIds)
			}
			return action.Outcome, err
		}
		if self.approvals == nil {
			return nil, fmt.Errorf("%w: approval %s waits for a person", ErrHarnessApprovalUnavailable, pending.ApprovalId)
		}
		approvalId := pending.ApprovalId
		if loopCall != nil {
			loopCall.asked = &harnessAskedRequest{approvalId: approvalId, action: request.Action}
		}
		if action.earlier != nil && 0 < len(step.awayIds) {
			self.openActs.show(approvalId, step.awayIds)
		}
		resumeWork = harnessObserveWorkWait(ctx, runId, agentId, "waiting for approval",
			AgentWorkAttentionApproval, approvalId.String())
		if !slices.Contains(announcedIds, approvalId) {
			announcedIds = append(announcedIds, approvalId)
			self.emitPending(approvalId)
		}
		if err := self.callStopped(ctx); err != nil {
			self.withdrawStopped(approvalId)
			self.emitLeft(announcedIds)
			return nil, err
		}
		status, err := self.approvals.Status(approvalId)
		if err != nil {
			return nil, err
		}
		switch status.State {
		case ApprovalStatusDenied, ApprovalStatusCancelled, ApprovalStatusExpired:
			resumeWork()
			self.emitResolved(approvalId)
			if pending.Shared && status.State != ApprovalStatusDenied {
				// nobody answered the request that this action waited on, which was another's: it asks for itself
				continue
			}
			return nil, fmt.Errorf("%w: approval %s is %s", ErrHarnessApprovalRefused, approvalId, status.State)
		}
		if status.State != ApprovalStatusPending && (presentedWith == nil || presentedWith.ApprovalId != approvalId ||
			harnessApprovalMoved(presentedWith, status)) {
			// a decision the last presentation may not have seen: present it again at once
			presentedWith = status
			continue
		}
		if isAway && !step.asksPerson {
			self.judgeOnceHeld()
		}
		// nothing new for the gate (no decision yet, or one it did not count): the loop parks the call where it may,
		// else waits for the approval to move
		if loopCall != nil && loopCall.parkable != nil && loopCall.parkable() {
			return nil, &harnessParkedError{ApprovalId: approvalId, Kind: request.Kind, Action: request.Action, facts: request.yesFacts(), NotAfter: status.NotAfter, actVersion: actVersion, shared: pending.Shared}
		}
		setWaiting(true)
		for moved := false; !moved; {
			row := harnessParkedRowOf(request.Kind)
			wait := &HarnessWait{Row: row, Cause: harnessParkedCause(row),
				Holds: HarnessWaitHoldsCall, On: "your approval " + approvalId.String(), Deadline: status.NotAfter,
				RunId: runId, AgentId: agentId}
			if loopCall != nil {
				wait.CallId = loopCall.ToolCallId()
			}
			owner := self.harness
			if owner == nil {
				owner = &Harness{clock: RealClock{}}
			}
			if wait.Deadline.IsZero() && owner.settings != nil {
				wait.Deadline = owner.clock.Now().Add(owner.settings.ParkedCallTimeout)
			}
			if err := owner.Wait(ctx, wait, changed, func() error { return ErrHarnessApprovalRefused }); err != nil {
				self.withdrawStopped(approvalId)
				self.emitLeft(announcedIds)
				return nil, err
			}
			now, err := self.approvals.Status(approvalId)
			if err != nil {
				return nil, err
			}
			if now.State == ApprovalStatusCancelled && !pending.Shared {
				// taken back, by the call's own agent or an approver: the gate would ask for the same action anew
				if err := self.callStopped(ctx); err != nil {
					self.emitLeft(announcedIds)
					return nil, err
				}
				self.emitResolved(approvalId)
				return nil, fmt.Errorf("%w: %w: approval %s", ErrHarnessApprovalRefused, ErrApprovalCancelled, approvalId)
			}
			moved = harnessApprovalMoved(status, now) || step.isJudged() || isAway && self.lease.actsNow()
			presentedWith = now
		}
		// the gate may be able to spend the approval and run the effect now
		setWaiting(false)
	}
}

// The approvals that can say whether the person gave one on this device while its store was silent, after since (record_approval_away.go).
type harnessAwayApprovals interface {
	approvedAway(approvalId Id, since time.Time) bool
}

var _ harnessAwayApprovals = (*harnessGateApprovals)(nil)

// See harnessAwayApprovals.
func (self *harnessGateApprovals) approvedAway(approvalId Id, since time.Time) bool {
	return self.gate.Inbox().approvedAway(approvalId, since)
}

// Whether the person can be asked for an action that has no claim.
func (self *HarnessRun) asksAway() bool {
	_, canSay := self.approvals.(harnessAwayApprovals)
	_, isOffline := self.lease.offlineSince()
	return canSay && isOffline
}

// The one exception to an outward action's need of the claim (DESIGN-COMPUTE 7.10): the store is silent, and the person approved this very
// request on this device since then. What nobody decided there and then waits, as does what was approved elsewhere or before, and an approval
// of which this process can't say when it was given, but for a run that the store was told nothing of (harness_untold.go).
func (self *HarnessRun) actsAway(approvalId Id) bool {
	approvals, canSay := self.approvals.(harnessAwayApprovals)
	if !canSay || approvalId == (Id{}) {
		return false
	}
	heldAt, isOffline := self.lease.offlineSince()
	if !isOffline || approvals.approvedAway(approvalId, heldAt) {
		return isOffline
	}
	inRun, canSay := self.approvals.(harnessRunApprovals)
	return canSay && self.lease.isUntold() && inRun.approvedIn(approvalId, self.runId)
}

// Has what the person was asked for without the claim judged again once it is there: a grant, or this device's own check, counts then.
func (self *HarnessRun) judgeOnceHeld() {
	if !self.isAskedAway.CompareAndSwap(false, true) {
		return
	}
	go func() {
		isHeld := self.lease.awaitHeld(self.lease.ctx, time.Time{}) && self.lease.awaitCard(self.lease.ctx, time.Time{}, true) == nil
		self.isAskedAway.Store(false)
		if isHeld {
			self.openActs.judged()
		}
	}()
}

// Why a call asks for nothing more: its context ended, or its agent was stopped. A call's context can end a moment after
// the stop, which by then took back what the call asked for and so woke it (runJobCall).
func (self *HarnessRun) callStopped(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if self.harness != nil {
		if agent, ok := self.harness.agentOf(self.agentId); ok && agent.run.Id() == self.runId && agent.isStopping() {
			return context.Canceled
		}
	}
	return nil
}

// Takes back what a call asked for while its agent's stop went through: the stop only took back what it found.
func (self *HarnessRun) withdrawStopped(approvalId Id) {
	runId, agentId := self.commandOrigin()
	if self.harness == nil || runId == nil || agentId == nil {
		return
	}
	agent, ok := self.harness.agentOf(self.agentId)
	if !ok || agent.run.Id() != self.runId || !agent.wasStopped() {
		return
	}
	if err := self.approvals.Withdraw(*runId, *agentId, approvalId, agent.wasStoppedByPerson()); err != nil {
		self.harness.log.Warningf("[harness]what a stopped agent asked for last was not taken back: %v", err)
	}
}

// A synchronous decision never opened a pending card. Its first use
// supplies the note directly from the decision verified by the gate.
// Still resolve any other approvals this call had announced earlier.
func (self *HarnessRun) emitGateDecisions(outcome *SidecarOutcome, announced []Id) {
	var immediate Id
	if self.emit != nil && outcome != nil && outcome.automatic != nil {
		note := outcome.automatic
		immediate = note.approvalId
		state := ApprovalStatusSpent
		if !outcome.State.final() {
			state = ApprovalStatusUncertain
		}
		score := float64(note.score) / safetyBasisPointsWhole
		self.emit(self.agentId, NewHarnessApprovalResolvedEvent(&HarnessApprovalResolved{
			ApprovalId: immediate, State: string(state), Channels: []string{"auto"},
			Auto: &HarnessAutoVerdict{Reason: SafetyReason(note.reason).String(), Score: &score},
		}))
	}
	for _, id := range announced {
		if id != immediate {
			self.emitResolved(id)
		}
	}
}

// The real gate may return a denial or cancellation directly when a known
// decision wakes the call. Close only previously announced approvals whose
// verified terminal state agrees with that refusal.
func (self *HarnessRun) emitApprovalGateRefusals(err error, approvalIds []Id) bool {
	var want ApprovalStatusState
	switch {
	case errors.Is(err, ErrApprovalDenied):
		want = ApprovalStatusDenied
	case errors.Is(err, ErrApprovalCancelled):
		want = ApprovalStatusCancelled
	default:
		return false
	}
	emitted := false
	for _, approvalId := range approvalIds {
		status, statusErr := self.approvals.Status(approvalId)
		if statusErr == nil && status.State == want {
			self.emitResolved(approvalId)
			emitted = true
		}
	}
	return emitted
}

// Whether an approval moved between two reads: its state, a decision kept, a use reserved.
func harnessApprovalMoved(before *ApprovalStatus, after *ApprovalStatus) bool {
	return before.State != after.State || len(before.Channels) != len(after.Channels) ||
		before.UsedCount != after.UsedCount || before.Uses != after.Uses
}

// Emits approval_pending for the request: its kind, its canonical text and its page as an approver's device renders them,
// and the evidence wanted. A request the approvals cannot render shows its id alone.
func (self *HarnessRun) emitPending(approvalId Id) {
	if self.emit == nil {
		return
	}
	pending := &HarnessApprovalPending{ApprovalId: approvalId, Evidence: self.evidenceWanted(), Tainted: self.Tainted()}
	if self.approvals != nil {
		if render, err := self.approvals.Render(approvalId); err == nil {
			pending.Kind = render.KindName
			if approvalPersonAlone(render.Kind) || slices.ContainsFunc(render.Meanings, func(note *ApprovalNote) bool { return note.Id == ApprovalNoteDoesCalendarSession }) {
				pending.Evidence = []string{"device", "presence"}
			}
			pending.Text = render.Text()
			pending.Page = render.Page()
			pending.Tainted = render.Tainted
			pending.Earlier = render.Earlier
		}
	}
	self.setCard(approvalId, true)
	self.emit(self.agentId, NewHarnessApprovalPendingEvent(pending))
}

// Notes whether an approval's card is open in the thread, and answers whether it was.
func (self *HarnessRun) setCard(approvalId Id, isOpen bool) bool {
	self.cardLock.Lock()
	defer self.cardLock.Unlock()
	wasOpen := self.cardIds[approvalId]
	if !isOpen {
		delete(self.cardIds, approvalId)
		return wasOpen
	}
	if self.cardIds == nil {
		self.cardIds = map[Id]bool{}
	}
	self.cardIds[approvalId] = true
	return wasOpen
}

// Emits approval_resolved for each approval of a call which ended whose card is still open in the thread, though it takes
// no decision any more. One that still waits is left, since another call may wait on it.
func (self *HarnessRun) emitLeft(approvalIds []Id) {
	if self.approvals == nil {
		return
	}
	for _, approvalId := range approvalIds {
		if status, err := self.approvals.Status(approvalId); err == nil && status.State != ApprovalStatusPending && self.setCard(approvalId, false) {
			self.emitResolved(approvalId)
		}
	}
}

// Emits approval_resolved: where the approval stands, the channels of its kept decisions, and for a decision the
// device's check made alone, its verdict and the note, never the person's approval.
func (self *HarnessRun) emitResolved(approvalId Id) {
	if self.emit == nil || self.approvals == nil {
		return
	}
	resolved := &HarnessApprovalResolved{ApprovalId: approvalId, State: string(ApprovalStatusApproved)}
	if status, err := self.approvals.Status(approvalId); err == nil {
		resolved.State = string(status.State)
		if status.State == ApprovalStatusPending {
			resolved.State = HarnessApprovalOutdated
		}
		self.countDecision(approvalId, status)
		automatic := 0 < len(status.Channels)
		for _, channel := range status.Channels {
			resolved.Channels = append(resolved.Channels, harnessApprovalChannelName(channel))
			if channel != protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO {
				automatic = false
			}
		}
		if automatic {
			resolved.Auto = &HarnessAutoVerdict{}
			if self.autoVerdicts != nil {
				if verdict, err := self.autoVerdicts.Verdict(approvalId); err == nil && verdict != nil {
					resolved.Auto = verdict
				}
			}
		}
	}
	self.setCard(approvalId, false)
	self.emit(self.agentId, NewHarnessApprovalResolvedEvent(resolved))
}

// Counts the person's decision of an approval. One that this device's check made alone is none of theirs, and one that ended
// without a decision or was taken back is no answer.
func (self *HarnessRun) countDecision(approvalId Id, status *ApprovalStatus) {
	if len(status.Channels) != 0 && !slices.ContainsFunc(status.Channels, func(channel protocol.ApprovalChannel) bool {
		return channel != protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO
	}) {
		return
	}
	switch status.State {
	case ApprovalStatusApproved, ApprovalStatusSpent, ApprovalStatusUncertain:
		self.runCounts().decided(approvalId, true)
	case ApprovalStatusDenied:
		self.runCounts().decided(approvalId, false)
	}
}

// The installed §16.6 gate's inbox and ledger, as a Harness run waits on them.
type harnessGateApprovals struct {
	gate *ApprovalGate
	// this device's approver, for what another device asked; nil where there is none
	approver func() (*ApprovalApprover, error)
}

// The approvals of the gate installed on sidecar, or an error where none is.
func newHarnessGateApprovals(sidecar *Sidecar) (HarnessApprovals, error) {
	gate, err := sidecar.ApprovalGate()
	if err != nil {
		return nil, err
	}
	return &harnessGateApprovals{gate: gate, approver: sidecar.ApprovalApprover}, nil
}

// The inbox's update callbacks.
func (self *harnessGateApprovals) AddUpdateCallback(callback ApprovalUpdateFunction) func() {
	return self.gate.Inbox().AddUpdateCallback(callback)
}

// The inbox's status of the approval.
func (self *harnessGateApprovals) Status(approvalId Id) (*ApprovalStatus, error) {
	return self.gate.Inbox().Status(approvalId)
}

// See HarnessApprovals.
func (self *harnessGateApprovals) WithdrawRun(runId Id, agentId Id, person bool) error {
	return self.gate.Inbox().WithdrawRun(runId, agentId, person)
}

// See HarnessApprovals.
func (self *harnessGateApprovals) Withdraw(runId Id, agentId Id, approvalId Id, person bool) error {
	return self.gate.Inbox().Withdraw(runId, agentId, approvalId, person)
}

// See HarnessApprovals.
func (self *harnessGateApprovals) CancelAsked(ctx context.Context, asked *ApprovalAsked, origin SidecarActOrigin) (func(ctx context.Context) error, error) {
	if self.approver == nil {
		return nil, ErrSidecarApprovalNotEligible
	}
	approver, err := self.approver()
	if err != nil {
		return nil, err
	}
	return approver.CancelAsked(ctx, asked, origin)
}

// The ledger's request for the approval, rendered as an approver's device shows it.
func (self *harnessGateApprovals) Render(approvalId Id) (*ApprovalRender, error) {
	state, err := self.gate.args.Ledger.State(approvalId)
	if err != nil {
		return nil, err
	}
	if state.Request == nil {
		return nil, fmt.Errorf("%w: %s", ErrApprovalUnknown, approvalId)
	}
	request, err := ParseStoredApprovalRequest(state.Request)
	if err != nil {
		return nil, err
	}
	return RenderApprovalRequest(request), nil
}
