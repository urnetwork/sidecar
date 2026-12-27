//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar_test

import (
	"testing"

	"github.com/urnetwork/sidecar"
)

// Two gateway grants of one agent on an enrolled device.
func TestGatewayGrantBudgets(t *testing.T) {
	world := newConfigFollowWorld(t, 1, nil)
	network := world.networks[0]
	running := world.host(network, nil)
	world.standing(running, network)
	sidecar.VerifyGatewayGrantBudgetsForTest(t, running)
}
