//go:build !sidecar_http

package sidecar_test

// A repo key handed on by a device about to leave (gkm_hand_on.go).

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A device about to leave hands its key on: not known to be held elsewhere while the one other reader has published no
// ReaderKey to deliver to, then delivered to it and known. A repo whose claim already reached another reader needs
// nothing.
func TestHandOnRepoKeyTellsWhenAnotherReaderHoldsIt(t *testing.T) {
	world := newGkmFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.holdAll()
	a := world.flows[world.a]
	world.stateFor()
	if handed, err := a.client.HandOnRepoKey(world.ctx, world.repoId); err != nil || !handed {
		t.Fatalf("a key its claim gave the other readers: %t %v", handed, err)
	}

	for _, device := range world.devices {
		if device != world.a {
			world.drop(device)
		}
	}
	joiner := world.admit("joiner")
	world.grant(false, joiner)
	world.stateFor()
	if handed, _ := a.client.HandOnRepoKey(world.ctx, world.repoId); handed {
		t.Fatal("a key the only other reader has no ReaderKey for counts as handed on")
	}

	world.flow(joiner)
	view := world.stateFor()
	if handed, err := a.client.HandOnRepoKey(world.ctx, world.repoId); err != nil || !handed {
		t.Fatalf("a key the other reader can take: %t %v", handed, err)
	}
	if deliveries := world.deliveriesTo(view, 1, joiner); len(deliveries) != 1 {
		t.Errorf("gkm holds %d deliveries to the other reader", len(deliveries))
	}
}
