//go:build !ios_extension && !sidecar_http

// A run's own budget at provider admission (DESIGN-COMPUTE §7.4's HarnessBudget, §7.9, §9.7, §16.4; HARNESS-MODES's
// harness-run-budget-accounting). Before a main turn or a compaction sends a priced remote call, the Harness holds the
// call's worst case against the run's cap and each capped ancestor's along the live parent chain, durably, in the
// device's budget ledger, and refuses the call with insufficient_quota, reason budget, period run, where one of them
// lacks the room; the failure choice then offers what it offers for any budget (harness_failure.go). The call's end
// settles the hold at its reported charge; a call refused before anything was sent (by the router before its stream,
// or by the path's own refusal before the stream started) releases it; a call whose charge never arrived is settled
// at the worst case it held, since it may have spent that.
//
// An agent's own budget for a day or a month (HarnessBudget's DayNanoUsd and MonthNanoUsd) is held the same way, in a tally
// of its UTC period under the agent's id, beside the budget the router checks for every agent by default: a person or a
// parent that gave the agent less is held to less. A child's calls count in its ancestors' own days and months, as in
// their runs, and a raise a person approved for the agent lifts its own cap with the default, until the period ends.
//
// The ledger, not the context record, carries what a run spent, keyed by its run id, so a restart, a reopen, a record
// branch, a change in strength or a schema reload resets nothing, and a child's spending counts in its ancestors' tallies.
// The run's own record (the turn meter, restored from its writer's nodes on reopen) is a floor under the ledger, so a
// tally the ledger pruned cannot give back room the record shows spent.
//
// A local model's call and a plan's spend no money, so no budget binds them (CO-9, CO-54). A call on the person's own
// provider key does, and the run's cap alone binds it, at its price (DESIGN-THIRD-PASS §56.6). A Harness with no
// run budget ledger, as on ur.io's page, refuses a run with a run cap every priced call: the check fails closed.
//
// In weak harness that enforced budget is the run's turn limit, with HarnessSettings.WeakMaxTurnCount turns a prompt as
// the backstop that ends the run with max_turns (Q-HARN-32), as they are the whole limit of a weak run on a local model
// or a plan's, which has nothing to spend; strong harness, and a weak run that spends with no enforced run budget, keep
// the per-prompt cap (turnCap).
//
// What stays open: settlement reads the charge the call reported, not an authenticated terminal receipt (the private
// V2 reservations and V3 settlement evidence in budget_ledger_run_*.go have no production caller), and a call whose
// outcome is unknown is never reconciled down from its worst case.

package sidecar

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"
)

// The device's ledger of run budgets (BudgetLedger on a Sidecar): a hold of a call's worst case in each budget,
// settled at its charge or released, kept in the sidecar's store.
type HarnessRunBudgetLedger interface {
	Hold(callId Id, budgets []*ComputeBudget, worstCase uint64) error
	Settle(callId Id, chargeNanoUsd uint64) error
	Release(callId Id) error
	Room(budget *ComputeBudget) uint64
}

// The run budgets' seam (BAL's, budget_ledger.go): the device's ledger, read at each call, and the most a call on a
// catalog entry can be charged (§9.7).
type HarnessRunBudgets interface {
	Ledger() (HarnessRunBudgetLedger, error)
	WorstCase(entry *InferCatalogEntry) (uint64, bool)
}

// One admitted call's hold, from admission to the call's end.
type harnessRunBudgetHold struct {
	ledger    HarnessRunBudgetLedger
	log       Logger
	callId    Id
	worstCase uint64
}

// The run budgets of a device that keeps the raises its person approved for an agent's day and month (budget_raises.go).
type harnessAgentBudgetRaises interface {
	// The highest amount agentId's budget for period is raised to now, 0 for none.
	raisedAgentBudget(agentId Id, period ComputeBudgetPeriod) uint64
}

// A raise of an agent's own budget for a UTC day or month, in force until the period ends.
type harnessPeriodRaise struct {
	capNanoUsd uint64
	until      time.Time
}

// An agent's own budget for a day or a month as the ledger has it now.
type harnessPeriodBudget struct {
	capNanoUsd  uint64
	roomNanoUsd uint64
}

// The cap on the agent's run: its budget's, or the higher one a person approved while it ran; 0 for none.
func (self *harnessAgent) runBudgetCap() uint64 {
	if self.spec == nil || self.spec.Budget == nil || self.spec.Budget.RunNanoUsd == 0 {
		return 0
	}
	return max(self.spec.Budget.RunNanoUsd, self.raisedRunNanoUsd.Load())
}

// Takes the raise of the agent's run a person approved (kind 21), once its use is done: the next call is held to the
// new cap. The device's ledger keeps no raise of a run (budget_raises.go), so a reopened run is back at its budget's.
func (self *harnessAgent) raiseRunBudget(capNanoUsd uint64) {
	for {
		held := self.raisedRunNanoUsd.Load()
		if capNanoUsd <= held || self.raisedRunNanoUsd.CompareAndSwap(held, capNanoUsd) {
			return
		}
	}
}

// Takes a raise of the agent's budget a person approved (kind 21), once its use is done: its run's, or its own day's or
// month's until the period it was taken in at the broker ends, which may be before its answer came.
func (self *harnessAgent) takeBudgetRaise(period ComputeBudgetPeriod, capNanoUsd uint64, taken time.Time) {
	switch period {
	case ComputeBudgetPeriodRun:
		self.raiseRunBudget(capNanoUsd)
	case ComputeBudgetPeriodDay, ComputeBudgetPeriodMonth:
		now, until := self.harness.clock.Now(), computeBudgetPeriodEnd(period, taken)
		if !now.Before(until) {
			return
		}
		for {
			held := self.raisedPeriods.Load()
			raises := map[ComputeBudgetPeriod]harnessPeriodRaise{}
			if held != nil {
				raises = maps.Clone(*held)
			}
			if raise, ok := raises[period]; ok && now.Before(raise.until) && capNanoUsd <= raise.capNanoUsd {
				return
			}
			raises[period] = harnessPeriodRaise{capNanoUsd: capNanoUsd, until: until}
			if self.raisedPeriods.CompareAndSwap(held, &raises) {
				return
			}
		}
	}
}

// The agent's own cap on a UTC day or month: its budget's, or the higher one a person approved for the period; 0 for none.
// The device's ledger keeps a raise by the agent whose budget it names, which a subagent's asker is (BillingAgentId), so
// the asker's raise leaves the subagent at the cap its launch gave it.
func (self *harnessAgent) periodBudgetCap(period ComputeBudgetPeriod) uint64 {
	if self.spec == nil || self.spec.Budget == nil {
		return 0
	}
	cap := self.spec.Budget.DayNanoUsd
	if period == ComputeBudgetPeriodMonth {
		cap = self.spec.Budget.MonthNanoUsd
	}
	if cap == 0 || self.harness == nil {
		return cap
	}
	if raises := self.raisedPeriods.Load(); raises != nil {
		if raise, ok := (*raises)[period]; ok && self.harness.clock.Now().Before(raise.until) {
			cap = max(cap, raise.capNanoUsd)
		}
	}
	if raises, ok := self.harness.runBudgets.(harnessAgentBudgetRaises); ok && self.spec.BillingAgentId == nil {
		cap = max(cap, raises.raisedAgentBudget(self.run.agentForBilling(self.id), period))
	}
	return cap
}

// The agent's budget with its caps as they stand now, the spec's own where nothing raised one.
func (self *harnessAgent) currentBudget() *HarnessBudget {
	if self.spec == nil || self.spec.Budget == nil {
		return nil
	}
	budget := *self.spec.Budget
	budget.RunNanoUsd = self.runBudgetCap()
	budget.DayNanoUsd = self.periodBudgetCap(ComputeBudgetPeriodDay)
	budget.MonthNanoUsd = self.periodBudgetCap(ComputeBudgetPeriodMonth)
	if budget == *self.spec.Budget {
		return self.spec.Budget
	}
	return &budget
}

// The run budgets a call of the agent spends, the agent's own first: each run's cap along the parent chain the
// Harness holds, keyed by the run's id, so a reopened run keeps its tally and siblings sharing a budget id count apart.
func (self *harnessAgent) runBudgetChain() []*ComputeBudget {
	chain := []*ComputeBudget{}
	for agent := self; agent != nil; agent = agent.parent {
		cap := agent.runBudgetCap()
		if cap == 0 || agent.run == nil {
			continue
		}
		chain = append(chain, &ComputeBudget{Name: ComputeBudgetNameRun, SubjectId: agent.run.Id(),
			Period: ComputeBudgetPeriodRun, CapNanoUsd: cap, DeviceCounts: true})
	}
	if self != nil && self.run != nil {
		return self.run.schedule.budgets(chain)
	}
	return chain
}

// The budgets for a day and a month a call of the agent spends beside those every agent is held to: the agent's own
// first, then each of its ancestors', by the agent's id.
func (self *harnessAgent) periodBudgetChain() []*ComputeBudget {
	chain := []*ComputeBudget{}
	for agent := self; agent != nil; agent = agent.parent {
		for _, period := range []ComputeBudgetPeriod{ComputeBudgetPeriodDay, ComputeBudgetPeriodMonth} {
			if cap := agent.periodBudgetCap(period); cap != 0 {
				chain = append(chain, &ComputeBudget{Name: ComputeBudgetNameOwn, SubjectId: agent.id, Period: period,
					CapNanoUsd: cap, DeviceCounts: true})
			}
		}
	}
	return chain
}

// The agent's own budgets for a day and a month and what the device's ledger has left of each, read only; none where it
// has no such budget or no ledger reads.
func (self *harnessAgent) observedPeriodBudgets() map[ComputeBudgetPeriod]harnessPeriodBudget {
	observed := map[ComputeBudgetPeriod]harnessPeriodBudget{}
	if self.harness == nil || self.harness.runBudgets == nil {
		return observed
	}
	ledger, err := self.harness.runBudgets.Ledger()
	if err != nil || ledger == nil {
		return observed
	}
	for _, budget := range self.periodBudgetChain() {
		if budget.SubjectId == self.id {
			observed[budget.Period] = harnessPeriodBudget{capNanoUsd: budget.CapNanoUsd, roomNanoUsd: ledger.Room(budget)}
		}
	}
	return observed
}

// The run budgets a web search of the agent's spends (R-SRCH-2, §21.9): the ones its model calls spend, in the same
// ledger, so neither spends past what the other left, and its own and its ancestors' days and months. None for a call no
// agent's loop makes.
func (self *harnessAgent) searchBudgets() []*ComputeBudget {
	if self == nil {
		return nil
	}
	chain := self.runBudgetChain()
	self.reserveForChecks(chain)
	return append(chain, self.periodBudgetChain()...)
}

// The run budgets that a search from outside an agent's own loop spends, by MCP or ur web-search, which knows the run it
// is bound to and maybe others of the same process: those that every open one of them spends, at the lowest cap, so a
// launching run's whichever of it and its sub-agents asks. None where none is this Harness's or they share no budget.
func (self *Harness) searchBudgetsOf(runIds []Id) []*ComputeBudget {
	bound := func() []*harnessAgent {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		found := []*harnessAgent{}
		for _, agent := range self.agents {
			if agent.run != nil && slices.Contains(runIds, agent.run.Id()) {
				found = append(found, agent)
			}
		}
		return found
	}()
	// asked outside the Harness's lock, since an agent's closing is its own lock's
	open := slices.DeleteFunc(bound, (*harnessAgent).isClosed)
	if len(open) == 0 {
		return nil
	}
	shared := open[0].searchBudgets()
	for _, agent := range open[1:] {
		chain := agent.searchBudgets()
		shared = slices.DeleteFunc(shared, func(budget *ComputeBudget) bool {
			i := slices.IndexFunc(chain, func(other *ComputeBudget) bool {
				return other.Name == budget.Name && other.SubjectId == budget.SubjectId && other.Period == budget.Period
			})
			if i < 0 {
				return true
			}
			budget.CapNanoUsd = min(budget.CapNanoUsd, chain[i].CapNanoUsd)
			return false
		})
	}
	return shared
}

// Takes what the final checks keep off each of chain's caps where the agent is past its first pass (§35.20), and whether
// it is. The ledger's keys stay the same under the lower limits, so siblings cannot both claim the reserved room in the
// interval before Hold.
func (self *harnessAgent) reserveForChecks(chain []*ComputeBudget) bool {
	if (self.spec == nil || !self.spec.laterStep) && self.deadlineSnapshot(self.harness.clock.Now()).FirstReady.IsZero() {
		return false
	}
	percent := uint64(min(100, max(0, self.harness.settings.Deadline.CheckReservePercent)))
	for _, budget := range chain {
		reserve := budget.CapNanoUsd/100*percent + (budget.CapNanoUsd%100*percent+99)/100
		budget.CapNanoUsd -= reserve
	}
	return true
}

// The turns one prompt runs before the run ends with stop reason max_turns, for the strength the context is in at the
// turn's start (Q-HARN-32, D-HARN-28): in weak harness, where a run budget this Harness's ledger enforces caps the
// run's calls, that budget is the run's limit and HarnessSettings.WeakMaxTurnCount the backstop, a positive cap the
// agent's spec names applying where it is lower; elsewhere strong's cap, the spec's or HarnessSettings.MaxTurnCount.
// A weak run on a local model or a plan's spends nothing a budget could bound, so the backstop alone is its cap. One
// that spends with no enforced run budget keeps strong's cap, so lifting the cap never leaves what it spends unbounded.
// Non-positive is no cap.
func (self *harnessAgent) turnCap() int {
	if self.template != nil {
		// what the run's meter had left as the attempt began, at either strength
		return int(self.template.turns.Load())
	}
	if !self.weakHarness() || self.spendsCredit() && (self.harness.runBudgets == nil || len(self.runBudgetChain()) == 0) {
		return self.maxTurns
	}
	backstop := self.harness.settings.WeakMaxTurnCount
	if self.spec != nil {
		if named := self.spec.MaxTurnCount; 0 < named && (backstop <= 0 || named < backstop) {
			return named
		}
	}
	return backstop
}

// Whether the calls of the agent's model spend the compute balance.
func (self *harnessAgent) spendsCredit() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.spends
}

// What the device's ledger has left of the run's own budget, read only: its cap less what the run and the runs it
// launched spent and hold; false where the run has no run cap or no ledger reads. An ancestor's room is another
// run's, which this run's meter never states.
func (self *harnessAgent) observedRunBudgetRoom() (uint64, bool) {
	cap := self.runBudgetCap()
	if cap == 0 || self.run == nil || self.harness.runBudgets == nil {
		return 0, false
	}
	ledger, err := self.harness.runBudgets.Ledger()
	if err != nil || ledger == nil {
		return 0, false
	}
	return ledger.Room(&ComputeBudget{Name: ComputeBudgetNameRun, SubjectId: self.run.Id(), Period: ComputeBudgetPeriodRun,
		CapNanoUsd: cap, DeviceCounts: true}), true
}

// Whether a call on entry spends money the run's budget counts: a TEE or direct model's, out of the compute balance, and
// one on the person's own provider key, out of their account there, since they set the cap in money (DESIGN-THIRD-PASS
// §56.6).
func harnessRunBudgetBinds(entry *InferCatalogEntry) bool {
	return entry != nil && (entry.Kind == InferCatalogKindTee || entry.Kind == InferCatalogKindDirect || entry.Kind == InferCatalogKindKey)
}

// The refusal of a call to model that budget, an agent's own for a day or a month, has no room for. The agent's own is
// raised as its agent budget is (harness_failure.go); an ancestor's is another agent's, whose room it does not state and
// which a raise of this one would not lift.
func (self *harnessAgent) periodBudgetRefusal(model string, budget *ComputeBudget, room uint64, worstCase uint64) *InferError {
	refusal := &InferError{Code: InferErrorInsufficientQuota, Model: model, Reason: InferQuotaReasonBudget,
		Budget: ComputeBudgetNameOwn, Period: budget.Period.String(),
		Message: fmt.Sprintf("the budget for the %s of an agent this one was launched from has no room for the call's worst case", budget.Period)}
	if budget.SubjectId == self.id {
		refusal.Budget = ComputeBudgetNameAgent
		refusal.Message = fmt.Sprintf("the agent's own budget for the %s has %s left, and the call could cost up to %s",
			budget.Period, computeBudgetMoneyText(room), computeBudgetMoneyText(worstCase))
	}
	return refusal
}

// Admits one call on selection against the budgets it spends, its run's and the agent's own for the day and the month,
// with its ancestors': no hold for a call none binds, else the hold the call's end must settle or release; an
// *InferError where a budget lacks room for the call's worst case or cannot be checked, nothing held then.
func (self *harnessAgent) admitRunBudget(selection *InferCatalogResolution) (*harnessRunBudgetHold, *InferError) {
	if refused := self.guestModelRefusal(selection); refused != nil {
		failure := &InferError{Code: InferErrorInsufficientQuota, Reason: InferQuotaReasonBudget, Budget: ComputeBudgetNameGuest,
			Period: ComputeBudgetPeriodRun.String(), Message: refused.Error()}
		if selection != nil {
			failure.Model = selection.Name
		}
		return nil, failure
	}
	if selection == nil || !harnessRunBudgetBinds(selection.Entry) {
		return nil, nil
	}
	chain, guests, periods := self.runBudgetChain(), self.guestBudgets(self.currentWork()), self.periodBudgetChain()
	if len(chain)+len(guests)+len(periods) == 0 {
		return nil, nil
	}
	refuse := func(message string) *InferError {
		return &InferError{Code: InferErrorInsufficientQuota, Model: selection.Name, Reason: InferQuotaReasonBudget,
			Budget: ComputeBudgetNameRun, Period: ComputeBudgetPeriodRun.String(), Message: message}
	}
	if self.run != nil && self.run.schedule != nil && (self.run.schedule.runNanoUsd == 0 || self.run.schedule.monthNanoUsd == 0) {
		return nil, refuse("this schedule has no approved allowance for priced calls")
	}
	// the run's own room, as the person sees it; an ancestor's is another run's, which a refusal never states
	short := func(room uint64, worstCase uint64) *InferError {
		return refuse(fmt.Sprintf("the run's budget has %s left, and the call could cost up to %s", computeBudgetMoneyText(room), computeBudgetMoneyText(worstCase)))
	}
	budgets := self.harness.runBudgets
	if budgets == nil {
		return nil, refuse("this device keeps no ledger of budgets, so a run or an agent with a budget of its own sends no priced call")
	}
	worstCase, priced := budgets.WorstCase(selection.Entry)
	if !priced && selection.Entry.Kind == InferCatalogKindKey {
		return nil, refuse("nobody has said what the model costs, so the run's budget can't count it: enter its price at the key")
	}
	if !priced {
		return nil, refuse("the model's worst case does not read, so the run's budget admits no call to it")
	}
	ledger, err := budgets.Ledger()
	if err != nil || ledger == nil {
		return nil, refuse(fmt.Sprintf("the device's budget ledger does not read, so the run's budget admits nothing: %v", err))
	}
	if self.reserveForChecks(chain) && 0 < worstCase &&
		slices.ContainsFunc(chain, func(budget *ComputeBudget) bool { return budget.CapNanoUsd == 0 }) {
		return nil, refuse("the run's budget is reserved for final checks")
	}
	var own *ComputeBudget
	if 0 < len(chain) && chain[0].SubjectId == self.run.Id() {
		own = chain[0]
	}
	if own != nil {
		// the run's record is a floor under its tally
		if recorded := own.CapNanoUsd - min(own.CapNanoUsd, self.runCharge()); recorded < worstCase {
			return nil, short(recorded, worstCase)
		}
	}
	callId := NewId()
	if err := ledger.Hold(callId, slices.Concat(chain, guests, periods), worstCase); err != nil {
		if !errors.Is(err, ErrBudgetExceeded) {
			return nil, refuse(fmt.Sprintf("the run's budget did not hold the call: %v", err))
		}
		if own != nil {
			if room := ledger.Room(own); room < worstCase {
				return nil, short(room, worstCase)
			}
		}
		if harnessGuestShort(ledger, guests, worstCase) {
			failure := refuse(fmt.Sprintf("the spending limit of the teammate this work is for has no room for the call, which could cost up to %s", computeBudgetMoneyText(worstCase)))
			failure.Budget = ComputeBudgetNameGuest
			self.holdGuests(TeamAgentHeldLimit)
			return nil, failure
		}
		for _, budget := range periods {
			if room := ledger.Room(budget); room < worstCase {
				return nil, self.periodBudgetRefusal(selection.Name, budget, room, worstCase)
			}
		}
		return nil, refuse("the budget of a run this one was launched from has no room for the call's worst case")
	}
	return &harnessRunBudgetHold{ledger: ledger, log: self.harness.log, callId: callId, worstCase: worstCase}, nil
}

// Gives the hold back with nothing spent: the router refused the call before any stream, so nothing was sent.
func (self *harnessRunBudgetHold) release() {
	if self == nil {
		return
	}
	if err := self.ledger.Release(self.callId); err != nil {
		// the hold stays, which only narrows the run's room
		self.log.Warningf("[harness]a refused call's run budget hold was not released: %v", err)
	}
}

// Whether a stream's failure is one the device's own path raises before a request reaches any provider, so nothing
// was charged (§6.4, §9.7: the broker refuses at its hold, before the operation row). A call the broker took is none of
// them, whatever its code.
func harnessRunBudgetUnsent(failure *InferError) bool {
	if failure == nil || failure.taken {
		return false
	}
	if failure.unspent {
		return true
	}
	switch failure.Code {
	case InferErrorInsufficientQuota, InferErrorModelRefused, InferErrorDisclosureRequired, InferErrorServiceModel,
		InferErrorTeeUnverified:
		return true
	}
	return false
}

// Ends the hold at the call's outcome: settled at the charge its usage reported; released where the stream ended in a
// refusal before anything streamed; else settled at the worst case it held, since a call whose charge never arrived
// may have spent that much.
func (self *harnessRunBudgetHold) end(usage *InferUsage, failure *InferError, started bool) {
	if self == nil {
		return
	}
	if usage == nil && !started && harnessRunBudgetUnsent(failure) {
		self.release()
		return
	}
	charge := self.worstCase
	if usage != nil && !usage.ChargeUnknown() {
		charge = usage.ChargeNanoUsd
	}
	if err := self.ledger.Settle(self.callId, charge); err != nil {
		// the hold stays at the worst case, which only narrows the run's room
		self.log.Warningf("[harness]a call's run budget hold did not settle: %v", err)
	}
}
