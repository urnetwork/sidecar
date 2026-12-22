//go:build sidecar_testhooks && !ios_extension && !sidecar_http

package sidecar

// The network this device's own Harness acts on, for a test that assembles a Harness around private parts
// (HarnessArgs.Network): it then follows the member's settings, such as who checks an unattended run.
func (self *Sidecar) HarnessNetworkForTest() harnessDesignNetwork {
	return &harnessSidecarNetwork{sidecar: self}
}

// The run budgets this device's own Harness checks, for the same test (HarnessArgs.RunBudgets): its budget ledger, without
// which a run with a run budget sends no priced call.
func (self *Sidecar) HarnessRunBudgetsForTest() HarnessRunBudgets {
	return &sidecarRunBudgets{sidecar: self}
}
