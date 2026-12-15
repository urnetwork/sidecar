//go:build !ios_extension && !sidecar_http && !js

// The turn meter reads the same device budget view as the compute tools.

package sidecar

import "context"

// Reads the device's budget for this agent while it is available.
func (self *harnessAgent) observedMeterBudget(ctx context.Context) *harnessMeterBudgetBalances {
	host := computeToolHostOf(self.harness)
	if host == nil {
		return nil
	}
	left, err := host.ComputeBudgetLeft(ctx, self.id)
	if err != nil {
		return nil
	}
	return harnessMeterBudgetBalancesOf(left)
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
