//go:build sidecar_testhooks && !sidecar_http && !js && !ios_extension

package fault

// FS-148's app-host case on T2 (fs148_apps.go), each run on a Net of its own.

import (
	"testing"

	"github.com/urnetwork/sidecar/sidecartest"
)

// The main case: a paired device's app makes a burner through the receiver.
func TestFs148AppsPairedMakesABurnerThroughTheReceiver(t *testing.T) {
	net := sidecartest.NewNet(t.Context(), nil)
	t.Cleanup(net.Close)
	Fs148AppsPairedMakesABurnerThroughTheReceiver(t, net)
}

// Its twin: the unpaired device pairs and makes its burner.
func TestFs148AppsUnpairedPairsAndMakesABurner(t *testing.T) {
	net := sidecartest.NewNet(t.Context(), nil)
	t.Cleanup(net.Close)
	Fs148AppsUnpairedPairsAndMakesABurner(t, net)
}
