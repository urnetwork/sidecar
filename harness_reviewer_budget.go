//go:build !ios_extension && !sidecar_http

// Independent reservations for the initial check and the revised delivery.
// The worker cannot turn either into spending room while it is running.
package sidecar

import (
	"context"
	"errors"
	"math"
	"slices"
	"sync/atomic"
)

// Two separate reservations. Each remains held until its check terminates
// or the run ends. Access belongs to the turn loop, before it parks calls.
type harnessReviewBudget struct {
	bind    func(context.Context, *harnessReviewCharge, *InferRequest) (context.Context, error)
	owner   HarnessRunBudgetLedger
	initial *harnessRunBudgetHold
	revised *harnessRunBudgetHold
	budgets []*ComputeBudget
	worst   uint64
	checks  int
	calls   int
	cost    uint64
	closed  atomic.Bool
	// whose limits a check spends as it is sent: a guest may have come into the run since the reservation
	agent     *harnessAgent
	selection *InferCatalogResolution
}

// Reserve the model's maximum input and output cost twice, also enforcing
// the agent's approved day and month limits. If one hold fails, unwind both.
func (self *harnessAgent) reserveReview(selection *InferCatalogResolution) (*harnessReviewBudget, error) {
	return self.reserveReviewAfter(selection, nil)
}

// A resumed prompt may have consumed one or both checks already. Only
// reserve the unspent checks, using the live budget and current price.
func (self *harnessAgent) reserveReviewAfter(selection *InferCatalogResolution, previous *harnessReviewBudget) (*harnessReviewBudget, error) {
	if harnessReviewPrivacy(selection) == 0 {
		return nil, ErrHarnessReviewUnavailable
	}
	if refused := self.guestModelRefusal(selection); refused != nil {
		return nil, refused
	}
	reserve := &harnessReviewBudget{agent: self, selection: selection}
	if previous != nil {
		if !previous.closed.Load() || previous.checks < 0 || previous.checks > 2 {
			return nil, ErrHarnessReviewUnavailable
		}
		reserve.checks, reserve.calls, reserve.cost = previous.checks, previous.calls, previous.cost
		if reserve.checks == 2 {
			return reserve, nil
		}
	}
	if !harnessRunBudgetBinds(selection.Entry) {
		if approved := self.reviewStart.standing; approved != nil && approved.card.WorstCaseNanoUsd != 0 {
			return nil, ErrHarnessReviewUnavailable
		}
		return reserve, nil
	}
	source := self.harness.runBudgets
	if source == nil {
		return nil, ErrHarnessReviewUnavailable
	}
	worst, ok := source.WorstCase(selection.Entry)
	if !ok || worst > math.MaxUint64/2 {
		return nil, ErrHarnessReviewUnavailable
	}
	if approved := self.reviewStart.standing; approved != nil && approved.card.WorstCaseNanoUsd != worst {
		return nil, ErrHarnessReviewUnavailable
	}
	if previous != nil && previous.worst != worst {
		return nil, ErrHarnessReviewUnavailable
	}
	reserve.worst = worst
	reserve.budgets = append(self.callBudgetChain(), self.periodBudgetChain()...)
	subject := self.run.agentForBilling(self.id)
	if limits := self.currentBudget(); limits != nil {
		if left := limits.RunNanoUsd - min(self.runCharge(), limits.RunNanoUsd); limits.RunNanoUsd > 0 && left < uint64(2-reserve.checks)*worst {
			return nil, &ComputeBudgetExceededError{Budget: ComputeBudgetNameRun, Period: ComputeBudgetPeriodRun, RoomNanoUsd: left}
		}
		add := func(period ComputeBudgetPeriod, capNanoUsd uint64) {
			if capNanoUsd > 0 {
				reserve.budgets = append(reserve.budgets, &ComputeBudget{Name: ComputeBudgetNameAgent, SubjectId: subject, Period: period, CapNanoUsd: capNanoUsd, DeviceCounts: true})
			}
		}
		add(ComputeBudgetPeriodDay, limits.DayNanoUsd)
		add(ComputeBudgetPeriodMonth, limits.MonthNanoUsd)
	}
	if native, ok := source.(interface {
		prepareReviewBudget(*harnessReviewBudget, *HarnessRun, *InferCatalogResolution) error
	}); ok && worst > 0 {
		if self.run == nil || self.run.AgentId() != self.id {
			return nil, ErrHarnessReviewUnavailable
		}
		if err := native.prepareReviewBudget(reserve, self.run, selection); err != nil {
			return nil, err
		}
	}
	if len(reserve.budgets) == 0 || worst == 0 {
		return reserve, nil
	}
	ledger, err := source.Ledger()
	if err != nil || ledger == nil || reserve.owner != nil && reserve.owner != ledger {
		return nil, ErrHarnessReviewUnavailable
	}
	slots, held := []**harnessRunBudgetHold{&reserve.initial, &reserve.revised}, uint64(0)
	for _, slot := range slots[reserve.checks:] {
		hold := &harnessRunBudgetHold{ledger: ledger, log: self.harness.log, callId: NewId(), worstCase: worst}
		if err := ledger.Hold(hold.callId, reserve.budgets, worst); err != nil {
			reserve.close()
			var exceeded *ComputeBudgetExceededError
			if errors.As(err, &exceeded) {
				// what is left counts the check that was held before this one, which is back
				return nil, &ComputeBudgetExceededError{Budget: exceeded.Budget, Period: exceeded.Period, RoomNanoUsd: exceeded.RoomNanoUsd + held}
			}
			return nil, err
		}
		*slot, held = hold, held+worst
	}
	return reserve, nil
}

// Return unconsumed checks when a run ends, including cancellation.
func (self *harnessReviewBudget) close() {
	self.closed.Store(true)
	self.initial.release()
	self.revised.release()
	self.initial = nil
	self.revised = nil
}

// Passed only between the reviewer and its selected, masked dispatch.
type harnessReviewChargeKey struct{}

// One reservation per actual delivery, even if a check needs two calls.
type harnessReviewCharge struct {
	bound    atomic.Bool
	epoch    atomic.Uint32
	replaced bool
	budget   *harnessReviewBudget
	hold     *harnessRunBudgetHold
	extra    *harnessRunBudgetHold
	guests   *harnessRunBudgetHold
	cost     uint64
}

// What the reviews under this hold came to so far: their checks and cost, over the first pass and each later item.
func (self *harnessDeliveryReviewer) spent() (int, uint64) {
	if self.budget == nil {
		return 0, 0
	}
	return self.budget.checks, self.budget.cost
}

// Whether one of the two checks the person approved for the run is left for a later item (§49.12). A delivery that is
// still to come needs one, which no item takes from it.
func (self *harnessDeliveryReviewer) room() bool {
	checks, _ := self.spent()
	if !self.judged {
		checks++
	}
	return self.budget != nil && !self.budget.closed.Load() && checks < 2
}

// A third delivery cannot consume a reservation the person never approved.
func (self *harnessReviewBudget) start() (*harnessReviewCharge, error) {
	if self == nil || self.closed.Load() {
		return nil, ErrHarnessReviewUnavailable
	}
	guests, err := self.holdGuests()
	if err != nil {
		return nil, err
	}
	charge := &harnessReviewCharge{budget: self, guests: guests}
	switch self.checks {
	case 0:
		charge.hold = self.initial
		self.initial = nil
	case 1:
		charge.hold = self.revised
		self.revised = nil
	default:
		guests.release()
		return nil, ErrBudgetExceeded
	}
	self.checks++
	return charge, nil
}

// Holds a check against the limits of the guests who came into the run after its reservation, nil where there are none.
func (self *harnessReviewBudget) holdGuests() (*harnessRunBudgetHold, error) {
	if self.agent == nil {
		return nil, nil
	}
	if refused := self.agent.guestModelRefusal(self.selection); refused != nil {
		return nil, refused
	}
	budgets := slices.DeleteFunc(self.agent.guestBudgets(self.agent.currentWork()), func(budget *ComputeBudget) bool {
		return slices.ContainsFunc(self.budgets, func(held *ComputeBudget) bool {
			return held.Name == budget.Name && held.SubjectId == budget.SubjectId
		})
	})
	if len(budgets) == 0 || self.worst == 0 {
		return nil, nil
	}
	ledger, err := self.agent.harness.runBudgets.Ledger()
	if err != nil || ledger == nil {
		return nil, ErrHarnessReviewUnavailable
	}
	hold := &harnessRunBudgetHold{ledger: ledger, log: self.agent.harness.log, callId: NewId(), worstCase: self.worst}
	if err := ledger.Hold(hold.callId, budgets, self.worst); err != nil {
		return nil, err
	}
	return hold, nil
}

// QD-2119. Retain the first hold and cover only its consumed part from
// headroom. The revised delivery's entire hold stays unavailable.
func (self *harnessReviewCharge) replace() error {
	if self.replaced || self.cost > self.budget.worst || math.MaxUint64-self.cost < self.budget.worst {
		return ErrBudgetExceeded
	}
	if self.guests != nil && self.cost != 0 {
		// their limit holds one call's worst case
		return ErrBudgetExceeded
	}
	if self.hold == nil || self.cost == 0 {
		self.replaced = true
		self.epoch.Add(1)
		self.bound.Store(false)
		return nil
	}
	extra := &harnessRunBudgetHold{ledger: self.hold.ledger, log: self.hold.log, callId: NewId(), worstCase: self.cost}
	if err := extra.ledger.Hold(extra.callId, self.budget.budgets, self.cost); err != nil {
		return err
	}
	self.extra = extra
	self.replaced = true
	self.epoch.Add(1)
	self.bound.Store(false)
	return nil
}

// Never trust an absent terminal receipt to give money back after dispatch.
func (self *harnessReviewCharge) record(cost uint64) {
	self.budget.calls++
	self.cost += min(cost, math.MaxUint64-self.cost)
	self.budget.cost += min(cost, math.MaxUint64-self.budget.cost)
}

// Split actual cost once, and release the unused portion of either hold.
// An unexpectedly high receipt is counted whole by the existing ledger.
func (self *harnessReviewCharge) finish() {
	self.epoch.Add(1)
	cost := self.cost
	self.guests.end(&InferUsage{ChargeNanoUsd: cost}, nil, true)
	if self.extra != nil {
		extra := cost - min(cost, self.budget.worst)
		self.extra.end(&InferUsage{ChargeNanoUsd: extra}, nil, true)
		cost -= extra
	}
	self.hold.end(&InferUsage{ChargeNanoUsd: cost}, nil, true)
}

// Separate line beside the turn meter. A malformed answer costs a call.
func (self *harnessReviewBudget) line() string {
	return harnessReviewMeterLine(self.checks, self.cost)
}
