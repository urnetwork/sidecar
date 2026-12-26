//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"testing"

	"github.com/urnetwork/sidecar"
)

// The ordinary $5 agent day leaves ten cents, then two dollars. The
// worker spends everything outside the reservations before either check.
func TestBudgetLedgerReviewDevice(t *testing.T) {
	world := newConfigFollowWorld(t, 1, nil)
	network := world.networks[0]
	running := world.host(network, nil)
	world.standing(running, network)
	sidecar.VerifyReviewDeviceBudgetForTest(t, running)
}

// What ur compute budget shows is what the device admits, and a raise the person approved lifts both.
func TestDeviceBudgetsAndRaise(t *testing.T) {
	world := newConfigFollowWorld(t, 1, nil)
	network := world.networks[0]
	running := world.host(network, nil)
	world.standing(running, network)
	sidecar.VerifyDeviceBudgetsForTest(t, running)
}
