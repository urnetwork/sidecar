//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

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
