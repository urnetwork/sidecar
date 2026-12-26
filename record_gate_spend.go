//go:build !ios_extension

// §16.6's spend steps for one use (MCP-M3-06; D-MCP-11, D-MCP-12, AU1-AU4, TS1, owner decision 142), which
// ApprovalGate.Authorize runs once it holds an approval for the action:
//
//	1  the approval's mutex (ApprovalLedger.Hold); the request binds this requester, run, agent, action and the
//	   action's detail, the socket name, local port, weight and ALPNs request_sha256 covers (QD-740, QD-772);
//	   spendable over the kept
//	   approving decisions, each approver's first, as §16.6's k approvers set (SpendableSet), its expiry test left out
//	   when this action's use is reserved already
//	2  that Reserve exists: the retry path, after the mutex
//	3  refuse: cancelled; spent at uses Reserves; stale in a tainted run on an untainted request, where a tainted
//	   request is filed and the answer is pending; a harness decision in a tainted run whose rule's own list does not
//	   name harness (owner decision 142); a channel-4 decision on a request its run did not file tainted (TS1,
//	   DESIGN-COMPUTE §27.9); expired past not_after, or for a gate kind past not_after minus §8.6's skew,
//	   so a prompt presentation meets the gate's clock; a kind with no registered Lookup; on Community, an effect
//	   whose store's holder is unreachable (SidecarEffectHolder), refused retryably with its *EvsHolderOfflineError,
//	   EVS_HOLDER_OFFLINE, so no use waits reserved on a holder the push could not reach. An effect that a private input
//	   of the person's still has to fill asks for it here, after the mutex, and steps 1 to 3 run again once it is
//	   answered (SidecarAskingEffect), so a call that waits for the person reserves nothing
//	4  Reserve{use_index = the count}, fsynced, the action's bytes kept in it: the linearization point of a local use
//	5  after the mutex: the effect under effect_key, the spend on its context (ApprovalSpendFromContext), record.effect's
//	   barriers around it. On Community a holder lost after step 4 leaves the push in the write queue under its
//	   effect_key, the use uncertain until Lookup finds it delivered (EvsWriteEffect, evs_lookup.go)
//	6  Outcome, fsynced between record.outcome's barriers: done with the effect's reference; not_done only where the
//	   effect proved it, never on a gate kind's second presentation, since the first may still commit; else uncertain;
//	   then the use's approval_use entry
//
// A retry finds its outcome: done or not_done answers it, the effect not run again (AU4); uncertain, or none after a
// kill, runs the effect again under the same key, which its component holds idempotent, until not_after plus
// ApprovalCompleteTimeout, past which it only reconciles by the kind's Lookup. Two callers of one action at once join
// one flight, keyed by effect_key, so both get one effect. A Reserve is never undone, and an uncertain use stays
// consumed: a different action never takes it (AU3).

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The private input an approved effect asks for ahead of its use was not given, or is waited for: the approval stands,
// with nothing used (SidecarAskingEffect). The effect's own error is joined to it.
var errApprovalInputOwed = errors.New("the approved call lacks the private input it asks for")

// What the mutex's steps decided for one use.
type approvalSpendPlan struct {
	request *StoredApprovalRequest
	// what the request's card rested on beside its action (SidecarRestingEffect)
	rests []byte
	// the use's Reserve, taken now or before
	reserve *ApprovalReserve
	// this action's use was reserved before this call: the retry path
	retry bool
	// the use's standing outcome before this call, nil for none
	outcome *ApprovalOutcome
	// the decisions the use spends on, each its Signed as stored, and their earliest not_after
	decisions      [][]byte
	notAfterMillis int64
	// Only the sole decision on the first use can supply a run note.
	automatic *approvalAutoReceipt
	// step 3's stale: the run is tainted and the request was not
	stale bool
	// step 3 passed, or the use is reserved already, and the effect asks the person for its private input before it runs
	asks bool
}

// The action a reserved use acts on: the bytes its Reserve keeps, else its request's own.
func (self *approvalSpendPlan) canonical() []byte {
	if len(self.reserve.Canonical) != 0 {
		return self.reserve.Canonical
	}
	return self.request.Action.Bytes
}

// The spend of one use of approvalId by action, joined by every caller of the same action while it runs. Sets
// action.Outcome and answers nil once the effect has an outcome.
func (self *ApprovalGate) spend(ctx context.Context, action *SidecarAction, stored *StoredCanonicalAction, approvalId Id, tainted bool) error {
	actionId := stored.ActionId(approvalId)
	effectKey := ApprovalEffectKey(approvalId, actionId)
	outcome, err := self.flights.do(ctx, string(effectKey[:]), func() (*SidecarOutcome, error) {
		return self.spendOnce(ctx, action, stored, approvalId, actionId, effectKey, tainted)
	})
	if err != nil {
		return err
	}
	outcome.effectKey = effectKey[:]
	action.Outcome = outcome
	return nil
}

// One flight of the spend: steps 1 to 4 under the approval's mutex, then the effect and its Outcome after it.
func (self *ApprovalGate) spendOnce(ctx context.Context, action *SidecarAction, stored *StoredCanonicalAction, approvalId Id,
	actionId [sha256.Size]byte, effectKey [sha256.Size]byte, tainted bool) (*SidecarOutcome, error) {
	kind := SidecarActionKind(stored.Action.GetKind())
	standing, err := self.standingSpend(ctx, action, approvalId)
	if err != nil {
		return nil, err
	}
	enclave := self.enclaveSpend(ctx, action, approvalId)
	take := func() (*approvalSpendPlan, error) {
		hold := self.args.Ledger.Hold(approvalId)
		defer hold.Release()
		return self.planWithHold(ctx, hold, action, stored, approvalId, actionId, effectKey, tainted, standing, enclave)
	}
	plan, err := take()
	for err == nil && plan.asks {
		if err := action.Effect.(SidecarAskingEffect).Ask(ctx); err != nil {
			return nil, fmt.Errorf("%w: %w", errApprovalInputOwed, err)
		}
		// the approval may have been cancelled or used while the person was asked
		plan, err = take()
	}
	if err != nil {
		return nil, err
	}
	if plan.stale {
		if _, exact := action.Effect.(approvalToolLaunch); exact {
			return nil, ErrApprovalRefused
		}
		// TS1: a decision on an untainted request spends nothing in a tainted run, so the run asks afresh, tainted, for
		// the template the action asks in its place where it asks one (owner decision 613)
		template, err := approvalActionTemplate(action, stored)
		if err != nil {
			return nil, err
		}
		filed, filedStored := approvalFiledAction(action, stored, template)
		request, err := self.router.findOrFile(ctx, filed, filedStored, true, nil)
		if err != nil {
			return nil, err
		}
		return nil, &ApprovalPendingError{ApprovalId: request.ApprovalId()}
	}
	if plan.outcome != nil && plan.outcome.State.final() {
		// AU4: the original outcome, the effect not run again
		return &SidecarOutcome{State: plan.outcome.State, EffectRef: bytes.Clone(plan.outcome.EffectRef)}, nil
	}
	spendCtx := withApprovalSpend(ctx, &ApprovalSpend{
		ApprovalId: approvalId, Decisions: plan.decisions, Action: plan.request.Action.Bytes, Detail: plan.request.Detail(),
	})
	spendCtx = approvalCommandContext(spendCtx, plan.request)
	// QD-2111. An unanswered command has no retry interval. The
	// only further operation is an authenticated claim lookup.
	if plan.retry && approvalIsCommand(stored) {
		return self.reconcileUse(spendCtx, approvalId, plan, kind, action.RunId)
	}
	if plan.retry && self.args.Clock.Now().After(self.completeBy(plan)) {
		return self.reconcileUse(spendCtx, approvalId, plan, kind, action.RunId)
	}
	if resting, ok := action.Effect.(SidecarRestingEffect); ok {
		resting.HeldTo(plan.rests)
	}
	return self.runEffect(spendCtx, action, approvalId, plan, kind)
}

// Until when a retry of the plan's use may run its effect again; past it, it only reconciles.
func (self *ApprovalGate) completeBy(plan *approvalSpendPlan) time.Time {
	return time.UnixMilli(plan.notAfterMillis).Add(self.args.Settings.ApprovalCompleteTimeout)
}

// Steps 1 to 4 under the approval's mutex: the request binds this requester, run, agent and action; spendable; the
// retry path where this action's use is reserved; step 3's refusals; and the Reserve.
func (self *ApprovalGate) planWithHold(ctx context.Context, hold *ApprovalHold, action *SidecarAction, stored *StoredCanonicalAction, approvalId Id,
	actionId [sha256.Size]byte, effectKey [sha256.Size]byte, tainted bool, standing *programStandingDecision, enclave []byte) (*approvalSpendPlan, error) {
	state, err := hold.State()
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
	completion := mailCompletionOf(ctx)
	if (request.Request.GetVersion() == approvalRequestVersion3) != (completion != nil) ||
		(completion != nil && (completion.approvalId != approvalId || completion.gate != self || completion.action != action)) {
		// Also refuse an explicit signed version-3 decision presented to an ordinary call.
		return nil, ErrApprovalRefused
	}
	if recordIdOf(request.Request.GetRequesterSidecarId()) != self.args.SidecarId ||
		recordIdOf(request.Request.GetRunId()) != approvalIdOrZero(action.RunId) ||
		recordIdOf(request.Request.GetAgentId()) != approvalIdOrZero(action.AgentId) {
		// request_sha256 binds the run and agent, so a decision on another run's request spends nothing here
		return nil, fmt.Errorf("%w: a decision on another requester's, run's or agent's request", ErrApprovalRefused)
	}
	if !bytes.Equal(request.Action.Bytes, stored.Bytes) &&
		!(request.Action.Action.GetScope() && ActionMatchesTemplate(request.Action, stored)) {
		return nil, fmt.Errorf("%w: a decision on another action", ErrApprovalRefused)
	}
	if !request.Detail().Equal(action.Detail) {
		// request_sha256 binds the socket name, local port, weight and ALPNs the approver saw (QD-740, QD-772), so a
		// decision spends on no other
		return nil, fmt.Errorf("%w: a decision on another socket name, local port, weight or alpn", ErrApprovalRefused)
	}
	plan := &approvalSpendPlan{request: request, rests: state.Rests}
	kept, denied := approvalKeptDecisions(state)
	existing := state.FindReserve(actionId[:])
	if existing != nil {
		// A lost launch result may only be reconciled by the device.
		if _, exact := action.Effect.(approvalToolLaunch); exact {
			return nil, ErrApprovalRefused
		}
		plan.retry = true
		plan.reserve = existing
		plan.outcome = state.Outcome(actionId[:])
		if plan.outcome != nil && plan.outcome.State.final() {
			return plan, nil
		}
	} else if denied {
		return nil, fmt.Errorf("%w: approval %s", ErrApprovalDenied, approvalId)
	}
	if len(kept) == 0 {
		return nil, &ApprovalPendingError{ApprovalId: approvalId}
	}

	// 1: spendable, its expiry test left to step 3 and the retry window where a use is reserved
	states, err := self.args.states()
	if err != nil {
		return nil, err
	}
	now := self.args.Clock.Now()
	kept, setAside := approvalSpendDecisions(states, state, request, now)
	decisions := make([]*StoredApprovalDecision, 0, len(kept))
	for _, decision := range kept {
		decisions = append(decisions, decision.decision)
		plan.decisions = append(plan.decisions, bytes.Clone(decision.stored))
	}
	input := &SpendInput{Action: request.Action, Spender: self.args.SidecarId, Now: now, Reserved: existing != nil}
	if standing != nil && (!approvalFiledIn(state) || action.RunId == nil || self.args.Runs.RunTainted(*action.RunId)) {
		return nil, ErrApprovalRefused
	}
	if !approvalEnclaveSpendable(states, self.args.SidecarId, request, kept, now, enclave) {
		return nil, ErrApprovalRefused
	}
	budget, err := spendableLocalSet(decisions, input, states, self.args.spendSettings().decisionSkew(), request, standing)
	if err != nil {
		if existing != nil {
			return nil, err
		}
		err = self.inbox.lackingRefusal(state, request, now, err)
		if pending := (*ApprovalPendingError)(nil); errors.As(err, &pending) && tainted && !request.Request.GetTainted() {
			// no approver still to come makes it one this run may spend, as below
			plan.stale = true
			return plan, nil
		}
		return nil, err
	}
	plan.notAfterMillis = budget.NotAfterMillis

	// 2: the retry path. A use reserved before a crash lost what the person typed with it, so it is asked for again here:
	// asked for by the effect itself, the wait would end the use not_done
	if existing != nil {
		if asking, ok := action.Effect.(SidecarAskingEffect); ok && !now.After(self.completeBy(plan)) {
			plan.asks = asking.Asks(ctx, existing.EffectKey)
		}
		return plan, nil
	}

	// 3: the refusals
	kind := SidecarActionKind(stored.Action.GetKind())
	switch {
	case state.Cancel != nil || self.inbox.logCancelled(approvalId):
		return nil, fmt.Errorf("%w: approval %s", ErrApprovalCancelled, approvalId)
	case budget.Uses <= uint32(len(state.Reserves)):
		return nil, fmt.Errorf("%w: approval %s", ErrApprovalSpent, approvalId)
	case tainted && !request.Request.GetTainted():
		plan.stale = true
		return plan, nil
	}
	if action.readerTarget {
		for _, decision := range decisions {
			if approvalChannelAuto(decision) || protocol.ApprovalChannel(decision.Decision.GetChannel()) == protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS {
				plan.stale = true
				return plan, nil
			}
		}
	}
	if tainted && !states.RuleNamesHarness(request.Action) {
		for _, decision := range decisions {
			if protocol.ApprovalChannel(decision.Decision.GetChannel()) == protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS {
				return nil, spendRefuse(SpendRefusalEvidence, errors.New("harness evidence counts in a tainted run only where its requests rule names harness"))
			}
		}
	}
	// TS1 for channel 4: an automatic decision answers only a request its run filed tainted (DESIGN-COMPUTE §27.9)
	if err := approvalAutoRequestCheck(request, decisions); err != nil {
		return nil, err
	}
	reserveBy := time.UnixMilli(budget.NotAfterMillis)
	if sidecarActionServerGated(kind) {
		reserveBy = reserveBy.Add(-self.args.spendSettings().decisionSkew())
	}
	if now.After(reserveBy) {
		return nil, fmt.Errorf("%w: approval %s", ErrApprovalExpired, approvalId)
	}
	if self.lookup(kind, stored.Bytes) == nil {
		return nil, fmt.Errorf("%w: kind %d", ErrApprovalNoLookup, kind)
	}
	if holder, ok := action.Effect.(SidecarEffectHolder); ok {
		// on Community, the store's holder unreachable: refused as it is, EVS_HOLDER_OFFLINE, which a retry once the
		// holder answers spends, no use reserved meanwhile
		if err := holder.HolderAway(); err != nil {
			return nil, err
		}
	}
	if asking, ok := action.Effect.(SidecarAskingEffect); ok && asking.Asks(ctx, nil) {
		plan.asks = true
		return plan, nil
	}

	// Serialize the last chance to withdraw with claiming this exact action, after holder and authority checks.
	if completion != nil && !completion.claim(ctx) {
		return nil, ErrApprovalCancelled
	}

	// 4: the Reserve, fsynced before the mutex is released
	if action.mayReserve != nil && !action.mayReserve(approvalId) {
		return nil, ErrApprovalRefused
	}
	payloadSha256 := stored.PayloadSha256()
	reserve, created, err := hold.reserveUse(stored.Bytes, actionId[:], payloadSha256[:], effectKey[:], budget.Uses, setAside)
	if err != nil {
		return nil, err
	}
	plan.reserve = reserve
	plan.retry = !created
	if created && len(decisions) == 1 {
		decision := decisions[0].Decision
		if verdict := decision.GetAutoVerdict(); decision.GetChannel() == uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO) && decision.GetAuto() && verdict != nil {
			plan.automatic = &approvalAutoReceipt{approvalId: approvalId, reason: verdict.GetReason(), score: verdict.GetScore()}
		}
	}
	return plan, nil
}

// Steps 5 and 6: the effect under the use's key, then its Outcome and approval_use entry.
func (self *ApprovalGate) runEffect(ctx context.Context, action *SidecarAction, approvalId Id, plan *approvalSpendPlan, kind SidecarActionKind) (*SidecarOutcome, error) {
	barrierKey := approvalId.String()
	testHookBarrier("record.effect.before", barrierKey)
	effectRef, runErr := action.Effect.Run(ctx, bytes.Clone(plan.reserve.EffectKey))
	testHookBarrier("record.effect.after", barrierKey)
	outcome := approvalOutcomeOfRun(effectRef, runErr, plan.retry && sidecarActionServerGated(kind))
	if err := self.recordOutcome(approvalId, plan.reserve, outcome, action.RunId); err != nil {
		return nil, err
	}
	outcome.automatic = plan.automatic
	return outcome, nil
}

// A retry past its completion window: only the kind's Lookup, its answer recorded where it proves done or not_done,
// and uncertain recorded once where none was. The answer carries ErrApprovalExpired as its error.
func (self *ApprovalGate) reconcileUse(ctx context.Context, approvalId Id, plan *approvalSpendPlan, kind SidecarActionKind, runId *Id) (*SidecarOutcome, error) {
	found := &SidecarOutcome{State: ApprovalOutcomeUncertain}
	if lookup := self.lookup(kind, plan.canonical()); lookup != nil {
		if answer, err := lookup(ctx, plan.canonical(), bytes.Clone(plan.reserve.EffectKey)); err == nil && answer != nil && answer.State.final() {
			found = &SidecarOutcome{State: answer.State, EffectRef: bytes.Clone(answer.EffectRef)}
		}
	}
	if found.State.final() || plan.outcome == nil {
		if err := self.recordOutcome(approvalId, plan.reserve, found, runId); err != nil {
			return nil, err
		}
	}
	if approvalIsCommand(plan.request.Action) {
		found.Err = fmt.Errorf("approval %s can only confirm a reserved command claim", approvalId)
		return found, nil
	}
	found.Err = fmt.Errorf("%w: approval %s's use only reconciles past not_after and its completion window", ErrApprovalExpired, approvalId)
	return found, nil
}

// Appends the use's Outcome between record.outcome's barriers, then files its approval_use entry. An Outcome not
// recorded leaves the use for a retry or a restart to complete; an entry not filed is logged, the Outcome standing.
func (self *ApprovalGate) recordOutcome(approvalId Id, reserve *ApprovalReserve, outcome *SidecarOutcome, runId *Id) error {
	row := &ApprovalOutcome{
		ActionId: bytes.Clone(reserve.ActionId),
		State:    outcome.State,
		Millis:   self.args.Clock.Now().UnixMilli(),
	}
	if outcome.State == ApprovalOutcomeDone {
		row.EffectRef = bytes.Clone(outcome.EffectRef)
	}
	barrierKey := approvalId.String()
	testHookBarrier("record.outcome.before", barrierKey)
	err := self.args.Ledger.Append(approvalId, row)
	testHookBarrier("record.outcome.after", barrierKey)
	if err != nil {
		return fmt.Errorf("approval %s's use %d has no recorded outcome, so a retry completes it: %w", approvalId, reserve.UseIndex, err)
	}
	if err := self.router.FileUse(approvalId, reserve, row, runId); err != nil {
		self.log.Warningf("[approval]approval %s's use %d has its outcome and no approval_use entry: %s", approvalId, reserve.UseIndex, err)
	}
	return nil
}

// The outcome of one run of an effect: done; not_done where the effect proved it and no earlier presentation of a
// gate kind can still commit; else uncertain.
func approvalOutcomeOfRun(effectRef []byte, runErr error, presentedBefore bool) *SidecarOutcome {
	switch {
	case runErr == nil:
		return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: bytes.Clone(effectRef)}
	case errors.Is(runErr, ErrSidecarEffectNotDone) && !presentedBefore:
		return &SidecarOutcome{State: ApprovalOutcomeNotDone, Err: runErr}
	}
	return &SidecarOutcome{State: ApprovalOutcomeUncertain, Err: runErr}
}

// Step 3's holder clause for an effect on this device's current store (SidecarEffectHolder.HolderAway): nil for a
// hosted store, one this device holds, or one whose holder answered its last dial; else an *EvsHolderOfflineError
// naming the holder, as a read away from it answers.
func (self *Sidecar) StoreHolderAway() error {
	return storageStateHolderAway(self.StorageStatus())
}

// The holder clause on one status: a holder never dialed yet counts as unreachable, since nothing proves it answers.
func storageStateHolderAway(state *SidecarStorageState) error {
	switch {
	case state == nil, state.Mode == "", state.Mode == string(StorageModeHosted), state.HolderThis, state.HolderReachable:
		return nil
	}
	away := &EvsHolderOfflineError{Holder: state.Holder}
	if state.HolderId != nil {
		away.HolderId = *state.HolderId
	}
	return away
}

// One spend in flight per effect key, which every caller of the same action joins (§16.6's retry row).
type approvalFlights struct {
	stateLock  sync.Mutex
	keyFlights map[string]*approvalFlight
	// called, in tests alone, as a caller joins a flight already running
	onJoin func(key string)
}

// One flight, and its answer once done is closed.
type approvalFlight struct {
	done    chan struct{}
	outcome *SidecarOutcome
	err     error
}

// No flight.
func newApprovalFlights() *approvalFlights {
	return &approvalFlights{keyFlights: map[string]*approvalFlight{}}
}

// Runs run once for key while callers wait on it: the first caller runs it, each that comes while it runs waits for
// its answer or its own ctx, and a caller after it ends runs it again, which finds the recorded outcome. Each caller
// gets its own copy of the outcome.
func (self *approvalFlights) do(ctx context.Context, key string, run func() (*SidecarOutcome, error)) (*SidecarOutcome, error) {
	flight, leader, onJoin := func() (*approvalFlight, bool, func(string)) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if flight, ok := self.keyFlights[key]; ok {
			return flight, false, self.onJoin
		}
		flight := &approvalFlight{done: make(chan struct{}), err: errors.New("the spend ended without an answer")}
		self.keyFlights[key] = flight
		return flight, true, nil
	}()
	if leader {
		func() {
			defer func() {
				func() {
					self.stateLock.Lock()
					defer self.stateLock.Unlock()
					delete(self.keyFlights, key)
				}()
				close(flight.done)
			}()
			flight.outcome, flight.err = run()
		}()
	} else {
		if onJoin != nil {
			onJoin(key)
		}
		select {
		case <-flight.done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if flight.outcome == nil {
		return nil, flight.err
	}
	outcome := *flight.outcome
	if !leader {
		outcome.automatic = nil
	}
	outcome.EffectRef = bytes.Clone(flight.outcome.EffectRef)
	return &outcome, flight.err
}
