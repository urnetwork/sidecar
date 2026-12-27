//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

// The budgets a search spends.

import (
	"testing"

	"github.com/urnetwork/sidecar"
)

// A search spends its run's budget and those of the runs it was launched from, beside its agent's and its device's.
func TestWebSearchSpendsItsRunsBudgets(t *testing.T) {
	world := newConfigFollowWorld(t, 1, nil)
	network := world.networks[0]
	running := world.host(network, nil)
	world.standing(running, network)
	sidecar.VerifySearchRunBudgetForTest(t, running)
}
