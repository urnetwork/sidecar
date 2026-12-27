//go:build !sidecar_http

package sidecar_test

import (
	"maps"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A device whose log stopped at a fork still rotates for a removal it verified, with no delivery to the device removed:
// a rotation only shrinks who reads.
func TestADeviceStoppedAtAForkStillRotatesForARemoval(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	a := world.flows[world.a]
	world.revoke(world.x)
	second := world.stateFor()
	a.authFork = sidecar.ErrConfigFork
	if err := a.client.RunPending(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	if gen2 := world.storedGeneration(second, 2); sidecar.GkmCause(gen2.Rotate.GetCause()) != sidecar.GkmCauseRemove {
		t.Errorf("the rotation while stopped: cause %d", gen2.Rotate.GetCause())
	}
	want := map[string]sidecar.GkmDeliveryKind{"s:b": sidecar.GkmDeliveryStaged, "s:c": sidecar.GkmDeliveryStaged, "s:p": sidecar.GkmDeliveryStaged}
	if recipients := world.deliveryRecipients(2); !maps.Equal(recipients, want) {
		t.Errorf("deliveries of generation 2: %v", recipients)
	}
}

// A device whose log stopped at a fork seals no key to a reader that has none, at its ask, at a sync or for a
// migration, since a newer entry may have revoked that reader. It does once it follows again.
func TestADeviceStoppedAtAForkDeliversNoKeyLate(t *testing.T) {
	world := newGkmFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.holdAll()
	a := world.flows[world.a]
	late := world.admit("late", sidecar.NewId())
	world.grant(false, late)
	state := world.stateFor()
	world.flow(late)
	a.authFork = sidecar.ErrConfigFork
	if err := a.client.DeliverLate(world.ctx, world.repoId, gkmHintRecipient(late)); err != nil || len(world.deliveriesTo(state, 1, late)) != 0 {
		t.Errorf("a late delivery while stopped: %v", err)
	}
	if err := a.client.SyncRepo(world.ctx, world.repoId); err != nil || len(world.deliveriesTo(state, 1, late)) != 0 {
		t.Errorf("a sync's delivery while stopped: %v", err)
	}
	if outcome, err := a.client.DeliverMigration(world.ctx, world.repoId, gkmHintRecipient(late)); err != nil || outcome != sidecar.GkmMigrationWaits ||
		len(world.deliveriesTo(state, 1, late)) != 0 {
		t.Errorf("a migration's delivery while stopped: %v %v", outcome, err)
	}
	a.authFork = nil
	if err := a.client.DeliverLate(world.ctx, world.repoId, gkmHintRecipient(late)); err != nil || len(world.deliveriesTo(state, 1, late)) != 1 {
		t.Errorf("a late delivery once it follows: %v", err)
	}
}
