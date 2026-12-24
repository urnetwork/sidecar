//go:build !sidecar_http

package sidecar_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A leaf whose log stopped at a fork adds nobody, hands no key on and writes no Welcome it owes, since a newer entry
// may have revoked who it would let in. It still removes a dropped leaf and rotates. Once it follows again it does
// what waited.
func TestALeafStoppedAtAForkLetsNobodyInAndStillRemoves(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	a := world.flows[world.a]
	world.revoke(world.x)
	d := world.admitReader("d", 1)
	world.stateFor()
	a.authFork = sidecar.ErrConfigFork
	if err := a.client.RunPending(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	if labels := world.rosterLabels(world.engineGroup(world.a)); !slices.Equal(labels, []string{"a", "b", "c", "p"}) {
		t.Errorf("the tree while stopped: %v", labels)
	}
	if newest := world.store.newestGeneration(world.groupId); newest != 2 {
		t.Errorf("the Remove was not followed by a rotation: generation %d", newest)
	}
	if world.store.callCount("ClaimKeyPackage") != 0 || len(world.store.welcomeEpochs(d)) != 0 {
		t.Errorf("the stopped leaf claimed or welcomed: %v", world.store.welcomeEpochs(d))
	}
	a.authFork = nil
	world.store.plant("UploadWelcome", true)
	if err := a.client.RunPending(world.ctx, world.repoId); !errors.Is(err, errGkmFakeFault) {
		t.Fatalf("the Add once it follows, killed at its Welcome: %v", err)
	}
	if labels := world.rosterLabels(world.engineGroup(world.a)); !slices.Contains(labels, "d") {
		t.Errorf("the tree once it follows: %v", labels)
	}
	// the log stops with that Welcome owed: it waits, and is not dropped
	a.restart()
	a.authFork = sidecar.ErrConfigFork
	if err := a.client.RunPending(world.ctx, world.repoId); err != nil || len(world.store.welcomeEpochs(d)) != 0 {
		t.Errorf("an owed Welcome while stopped: %v %v", world.store.welcomeEpochs(d), err)
	}
	a.authFork = nil
	if err := a.client.RunPending(world.ctx, world.repoId); err != nil || len(world.store.welcomeEpochs(d)) != 1 {
		t.Errorf("the owed Welcome once it follows: %v %v", world.store.welcomeEpochs(d), err)
	}
}

// A device whose log stopped at a fork seals no key to a reader that asks late, and does once it follows again.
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
	if outcome, err := a.client.DeliverMigration(world.ctx, world.repoId, gkmHintRecipient(late)); err != nil || outcome != sidecar.GkmMigrationWaits ||
		len(world.deliveriesTo(state, 1, late)) != 0 {
		t.Errorf("a migration's delivery while stopped: %v %v", outcome, err)
	}
	a.authFork = nil
	if err := a.client.DeliverLate(world.ctx, world.repoId, gkmHintRecipient(late)); err != nil || len(world.deliveriesTo(state, 1, late)) != 1 {
		t.Errorf("a late delivery once it follows: %v", err)
	}
}

// A joiner whose Welcome never appeared is removed and added in one commit. A leaf stopped at a fork leaves it in the
// tree: nothing dropped it, and a Remove without its Add is one that every member refuses.
func TestALeafStoppedAtAForkRemovesNoJoinerItMayNotAdd(t *testing.T) {
	world, _ := newGkmWelcomeWatchWorld(t, 2, true)
	b := world.flows[world.b]
	if err := b.client.RunPending(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	world.advance(sidecar.DefaultGkmSettings().WelcomeTimeout)
	b.authFork = sidecar.ErrConfigFork
	if err := b.client.RunPending(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	if newest, _ := world.store.newestEpoch(world.groupId); newest != 2 || world.store.callCount("WelcomeStands") != 1 {
		t.Errorf("while stopped: epoch %d, %d asks", newest, world.store.callCount("WelcomeStands"))
	}
	b.authFork = nil
	if err := b.client.RunPending(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	if newest, _ := world.store.newestEpoch(world.groupId); newest != 3 {
		t.Errorf("once it follows: epoch %d", newest)
	}
}
