//go:build !ios_extension && !sidecar_http && !js

// The turn meter reads the same device budget view as the compute tools.

package sidecar

import (
	"context"
	"math"
)

// Reads the device's budget for this agent, by the id its calls are charged to, while it is available, and what the
// device's ledger has left of the run's own budget, which the run's launched children spend from too
// (harness_run_budget.go).
func (self *harnessAgent) observedMeterBudget(ctx context.Context) *harnessMeterBudgetBalances {
	var balances *harnessMeterBudgetBalances
	if host := computeToolHostOf(self.harness); host != nil {
		if left, err := host.ComputeBudgetLeft(ctx, self.run.agentForBilling(self.id)); err == nil {
			balances = harnessMeterBudgetBalancesOf(left)
		}
	}
	if room, ok := self.observedRunBudgetRoom(); ok {
		if balances == nil {
			balances = &harnessMeterBudgetBalances{}
		}
		roomNanoUsd := int64(min(room, math.MaxInt64))
		if balances.runNanoUsd == nil || roomNanoUsd < *balances.runNanoUsd {
			balances.runNanoUsd = &roomNanoUsd
		}
	}
	return balances
}

// Carries only the observed balances from the device view.
func harnessMeterBudgetBalancesOf(left *ComputeBudgetLeft) *harnessMeterBudgetBalances {
	if left == nil {
		return nil
	}
	amount := func(period *ComputeBudgetPeriodLeft) *int64 {
		if period == nil {
			return nil
		}
		return period.LeftNanoUsd
	}
	return &harnessMeterBudgetBalances{
		runNanoUsd:   amount(left.Run),
		dayNanoUsd:   amount(left.Day),
		monthNanoUsd: amount(left.Month),
	}
}
