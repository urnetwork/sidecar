//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

// The day's budget of an agent opened with none of its own.

import (
	"testing"

	"github.com/urnetwork/sidecar"
)

// An agent opened with no budget of its own spends the default $5 day of an enrolled device.
func TestDeviceBudgetsCountCharges(t *testing.T) {
	world := newConfigFollowWorld(t, 1, nil)
	network := world.networks[0]
	running := world.host(network, nil)
	world.standing(running, network)
	sidecar.VerifyDeviceBudgetsCountChargesForTest(t, running)
}

// An enrolled device's budgets name the agents that work in its Harness.
func TestComputeBudgetsNameHarnessAgents(t *testing.T) {
	world := newConfigFollowWorld(t, 1, nil)
	network := world.networks[0]
	running := world.host(network, nil)
	world.standing(running, network)
	sidecar.VerifyComputeBudgetsNameHarnessAgentsForTest(t, running)
}
