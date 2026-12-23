package main

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
)

// ur daemon hands the executed drops a network's evs client reads to that network's own Sidecar (D-CORE-19), whose
// refusal of a call naming no drop shows it was reached: with none bound the client answers that nothing here applies
// drops.
func TestDaemonAppliesDropsThroughItsNetwork(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	network := world.networks[0]
	running := world.host(network, nil)
	world.standing(running, network)
	evs, err := testUrClientsOf(running).evsClient()
	if err != nil {
		t.Fatal(err)
	}
	if err := evs.ApplyExecutedDrop(world.ctx, nil); !errors.Is(err, sidecar.ErrSidecarDropArgs) {
		t.Errorf("a drop the daemon's evs client reads: %v", err)
	}
}
