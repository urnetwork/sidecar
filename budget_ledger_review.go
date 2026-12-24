//go:build !ios_extension && !sidecar_http && !js

// The two local delivery checks share the worker's ceilings. Each check can
// spend only its own reservation, once, through the ordinary budget gate.
package sidecar

import (
	"context"
	"encoding/hex"
	"slices"
	"sync/atomic"
)

// Count overlapping caps once, applying the narrowest. The broker alone
// counts network and member limits and remains authoritative for them.
func reviewDeviceBudgets(inputs ...[]*ComputeBudget) []*ComputeBudget {
	byKey := map[string]*ComputeBudget{}
	var budgets []*ComputeBudget
	for _, input := range inputs {
		for _, budget := range input {
			if !budget.DeviceCounts {
				continue
			}
			key := budget.Key()
			if prior := byKey[key]; prior != nil {
				prior.CapNanoUsd = min(prior.CapNanoUsd, budget.CapNanoUsd)
				continue
			}
			clone := *budget
			byKey[key] = &clone
			budgets = append(budgets, &clone)
		}
	}
	return budgets
}

// A snapshot of the registered device and both agent identities, private
// to the two reservations of a single run.
type reviewBudgetScope struct {
	network    Id
	device     Id
	client     Id
	generation int64
	run        Id
	active     Id
	billing    Id
	model      InferCatalogResolution
	ledger     *BudgetLedger
	ordinary   []*ComputeBudget
}

// Both the reservation and its use have to see the ordinary current policy.
func (self *Sidecar) reviewBudgetLimits(billing Id) ([]*ComputeBudget, error) {
	now := self.clock.Now()
	call, err := self.computeBudgetCall(&billing, now)
	if err != nil {
		return nil, err
	}
	return ComputeBudgetsFor(call, self.settings.Budget, now), nil
}

// Read the durable subject under the enrolled identity. A reboot, switch
// of client, or replacement of the ledger cannot move a reservation.
func (self *sidecarRunBudgets) prepareReviewBudget(reserve *harnessReviewBudget, run *HarnessRun, selection *InferCatalogResolution) error {
	identity := self.sidecar.currentIdentity()
	if identity == nil || run.billingAgentId == nil || *run.billingAgentId == (Id{}) || run.Id() == (Id{}) || run.AgentId() == (Id{}) || !selection.Entry.matchesPolicyModel() {
		return ErrHarnessReviewUnavailable
	}
	billing := *run.billingAgentId
	limits, err := self.sidecar.reviewBudgetLimits(billing)
	if err != nil {
		return ErrHarnessReviewUnavailable
	}
	ledger, err := self.sidecar.BudgetLedger()
	if err != nil || ledger == nil {
		return ErrHarnessReviewUnavailable
	}
	scope := &reviewBudgetScope{
		network: identity.NetworkId, device: identity.SidecarId, client: identity.ClientId, generation: identity.Generation,
		run: run.Id(), active: run.AgentId(), billing: billing, ledger: ledger, model: *selection, ordinary: reviewDeviceBudgets(limits),
	}
	scope.model.Entry = selection.Entry.clone()
	if !scope.matches(self.sidecar.currentIdentity(), ledger) || len(scope.ordinary) == 0 {
		return ErrHarnessReviewUnavailable
	}
	reserve.budgets = reviewDeviceBudgets(reserve.budgets, scope.ordinary)
	reserve.owner = ledger
	reserve.bind = scope.bind
	return nil
}

// The signed generation and the enrolled owner's current ledger both have
// to survive any wait before first use or the final dispatch.
func (self *reviewBudgetScope) matches(identity *SidecarIdentity, ledger *BudgetLedger) bool {
	return identity != nil && identity.NetworkId == self.network && identity.SidecarId == self.device &&
		identity.ClientId == self.client && identity.Generation == self.generation && self.generation > 0 && self.ledger == ledger
}

// A capability internal to a single masked request. No wire field can
// supply it, and even repeating the original request cannot reuse it.
type reviewBudgetInvocation struct {
	scope    *reviewBudgetScope
	request  *InferRequest
	limits   []*ComputeBudget
	hold     Id
	worst    uint64
	extra    Id
	consumed uint64
	charge   *harnessReviewCharge
	epoch    uint32
	ready    atomic.Pointer[InferCall]
	checked  atomic.Bool
	sent     atomic.Bool
}

// Key for the native invocation, distinct from the pre-dispatch check.
type reviewBudgetInvocationKey struct{}

// Freeze the check's remaining reservation and the newly approved
// headroom, if this is the one replacement after a malformed answer.
func (self *reviewBudgetScope) bind(ctx context.Context, charge *harnessReviewCharge, request *InferRequest) (context.Context, error) {
	if !charge.bound.CompareAndSwap(false, true) || charge.hold == nil || charge.hold.ledger != self.ledger ||
		charge.hold.worstCase != charge.budget.worst || charge.hold.callId == (Id{}) || charge.budget.closed.Load() {
		return nil, ErrHarnessReviewUnavailable
	}
	invocation := &reviewBudgetInvocation{scope: self, charge: charge, epoch: charge.epoch.Load(), request: request, limits: charge.budget.budgets,
		hold: charge.hold.callId, worst: charge.hold.worstCase, consumed: charge.cost}
	if charge.cost > 0 {
		if !charge.replaced || charge.extra == nil || charge.extra.ledger != self.ledger || charge.extra.worstCase != charge.cost ||
			charge.extra.callId == invocation.hold || charge.extra.callId == (Id{}) || charge.cost > invocation.worst {
			return nil, ErrBudgetExceeded
		}
		invocation.extra = charge.extra.callId
	}
	return context.WithValue(ctx, reviewBudgetInvocationKey{}, invocation), nil
}

// Resolve under the same signed selection as the reservation. Catalog
// prices are checked independently of the policy's model identity.
func (self *reviewBudgetInvocation) accepts(call *InferCall) bool {
	scope := self.scope
	request := self.request
	if request == nil || request != call.Request || request.RunId == nil || *request.RunId != scope.run ||
		request.AgentId == nil || *request.AgentId != scope.active || request.billingAgentId == nil ||
		*request.billingAgentId != scope.billing || request.Model != scope.model.Name || request.alternate != nil ||
		request.ToolChoice != "none" || len(request.Tools) != 0 || request.Binding != nil || call.Entry == nil || call.Entry.Remote == nil {
		return false
	}
	current := &InferCatalogResolution{Entry: call.Entry, Name: call.Name, Effort: call.Effort}
	price, now := scope.model.Entry.Remote, call.Entry.Remote
	worst, ok := computeBudgetWorstCase(call.Entry)
	return ok && worst == self.worst && inferModelSelectionMatches(&scope.model, current) &&
		price.InputNanoUsdPerMillion == now.InputNanoUsdPerMillion && price.OutputNanoUsdPerMillion == now.OutputNanoUsdPerMillion &&
		price.CachedInputNanoUsdPerMillion == now.CachedInputNanoUsdPerMillion
}

// Check and then confirm immediately before delivery. These are two
// stages of one dispatch. Neither operation modifies the ledger.
func (self *reviewBudgetInvocation) verify(ctx context.Context, call *InferCall, identity *SidecarIdentity, ledger *BudgetLedger, ordinary []*ComputeBudget, final bool) error {
	if final {
		if self.ready.Load() != call || !self.sent.CompareAndSwap(false, true) {
			return ErrBudgetExceeded
		}
	} else if !self.checked.CompareAndSwap(false, true) {
		return ErrBudgetExceeded
	}
	if ctx.Err() != nil || ctx.Value(programScheduledCheckKey{}) != nil || ctx.Value(reviewBudgetInvocationKey{}) != self ||
		!self.scope.matches(identity, ledger) || !self.accepts(call) {
		return ErrBudgetExceeded
	}
	current := reviewDeviceBudgets(ordinary)
	if len(current) != len(self.scope.ordinary) {
		return ErrBudgetExceeded
	}
	for _, now := range current {
		old := slices.IndexFunc(self.scope.ordinary, func(budget *ComputeBudget) bool { return now.Key() == budget.Key() })
		if old < 0 || now.CapNanoUsd < self.scope.ordinary[old].CapNanoUsd {
			return ErrBudgetExceeded
		}
	}
	if err := ledger.checkReviewHold(ctx, self); err != nil {
		return err
	}
	if !final {
		self.ready.Store(call)
	}
	return nil
}

// A release, turnover of a period, or a newly overdrawn cap invalidates
// the check. Compare totals directly, since zero room can also mean that
// the recorded use has already exceeded the cap.
func (self *BudgetLedger) checkReviewHold(ctx context.Context, invocation *reviewBudgetInvocation) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if ctx.Err() != nil || invocation.charge.budget.closed.Load() || invocation.charge.epoch.Load() != invocation.epoch || self.runBudgetRetired || self.runBudgetNeedsCommit || len(invocation.limits) == 0 || self.refreshWithLock() != nil {
		return ErrBudgetExceeded
	}
	now := self.clock.Now()
	keys := make([]string, 0, len(invocation.limits))
	for _, budget := range invocation.limits {
		window, _ := budgetLedgerWindow(budget, now)
		key := budgetLedgerTallyKey(budget.Key(), window)
		tally := self.state.tally(key)
		if tally == nil || tally.HeldNanoUsd < invocation.worst+invocation.consumed ||
			tally.HeldNanoUsd > budget.CapNanoUsd || tally.SettledNanoUsd > budget.CapNanoUsd-tally.HeldNanoUsd {
			return ErrBudgetExceeded
		}
		keys = append(keys, key)
	}
	covers := func(id Id, amount uint64) bool {
		call := hex.EncodeToString(id.Bytes())
		return slices.ContainsFunc(self.state.Holds, func(hold *budgetLedgerHold) bool {
			return hold.Call == call && hold.AmountNanoUsd == amount && slices.Equal(hold.Tallies, keys)
		})
	}
	if !covers(invocation.hold, invocation.worst) || invocation.consumed > 0 && !covers(invocation.extra, invocation.consumed) {
		return ErrBudgetExceeded
	}
	return nil
}
