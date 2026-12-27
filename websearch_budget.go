//go:build !ios_extension && !sidecar_http

// The device's budgets as a search spends them, on the legs that run the budget ledger (DESIGN-COMPUTE §16.4, §21.9;
// SRCH-M13-02; budget_ledger.go): a search's price held against the budgets a call from this sidecar naming its agent
// spends, settled where its payment may have settled and released where nothing was paid.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

// The device's budget ledger as a search spends it: the budgets a call from this sidecar naming the agent spends, and
// those of the run that asks, which its Harness's model calls count in the same ledger (harness_run_budget.go), the
// search's price held, settled or released as a remote call's worst case is (budget_ledger.go).
type webSearchSidecarBudget struct {
	sidecar *Sidecar
}

// See WebSearchBudget.
func (self *webSearchSidecarBudget) Hold(ctx context.Context, holdId Id, agentId *Id, runBudgets []*ComputeBudget, priceNanoUsd int64) error {
	if priceNanoUsd < 0 {
		return errors.New("a negative price")
	}
	now := self.sidecar.clock.Now()
	call, err := self.sidecar.computeBudgetCall(agentId, now)
	if err != nil {
		return err
	}
	ledger, err := self.sidecar.BudgetLedger()
	if err != nil {
		return err
	}
	settings := self.sidecar.settings.Budget
	if settings == nil {
		settings = DefaultBudgetSettings()
	}
	// a guest's limit is one more budget the call spends (harness_guest_budget.go)
	budgets := slices.Concat(runBudgets, ComputeBudgetsFor(call, settings, now), harnessGuestBudgetsOf(ctx))
	err = ledger.Hold(holdId, budgets, uint64(priceNanoUsd))
	var exceeded *ComputeBudgetExceededError
	if errors.As(err, &exceeded) && slices.ContainsFunc(runBudgets, func(budget *ComputeBudget) bool {
		return budget.Name == exceeded.Budget && budget.Period == exceeded.Period
	}) {
		if exceeded.Budget == ComputeBudgetNameOwn {
			return fmt.Errorf("%w: this agent's budget for the %s, or that of an agent it was launched from, has no room for the search",
				ErrBudgetExceeded, exceeded.Period)
		}
		// it may be the budget of a run this one was launched from, whose room a refusal never states
		return fmt.Errorf("%w: this run's budget, or that of a run it was launched from, has no room for the search", ErrBudgetExceeded)
	}
	return err
}

// See WebSearchBudget.
func (self *webSearchSidecarBudget) Settle(holdId Id, priceNanoUsd int64) error {
	ledger, err := self.sidecar.BudgetLedger()
	if err != nil {
		return err
	}
	return ledger.Settle(holdId, uint64(max(priceNanoUsd, 0)))
}

// See WebSearchBudget.
func (self *webSearchSidecarBudget) Release(holdId Id) error {
	ledger, err := self.sidecar.BudgetLedger()
	if err != nil {
		return err
	}
	return ledger.Release(holdId)
}
