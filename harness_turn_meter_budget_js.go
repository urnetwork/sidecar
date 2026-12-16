//go:build js && !ios_extension && !sidecar_http

// The browser's turn meter has no device budget ledger to read.

package sidecar

import "context"

// Leaves the device balances unknown. The shared meter can still use an explicit run cap.
func (*harnessAgent) observedMeterBudget(context.Context) *harnessMeterBudgetBalances {
	return nil
}
