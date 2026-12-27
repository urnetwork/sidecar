//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

package sidecar

// The run budgets this device's own Harness checks, for the same test (HarnessArgs.RunBudgets): its budget ledger, without
// which a run with a run budget sends no priced call.
func (self *Sidecar) HarnessRunBudgetsForTest() HarnessRunBudgets {
	return &sidecarRunBudgets{sidecar: self}
}
