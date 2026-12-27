//go:build !sidecar_http

// Group sync on the fake gkm (KEYS-M2-23; §22.5's KF5 and KF7 rows, DESIGN-DETAILS 6.6's wait rows): a device far
// behind taking every generation at one sync, one with no delivery of the newest asking late once an interval until a
// holder delivers, KF7 with gkm stopped, and the yields of a page Worker's flows.

package sidecar_test

import (
	"encoding/hex"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// count rotations asked for by a device.
func (self *gkmFlowWorld) rotations(device *gkmWorldDevice, count int) {
	self.t.Helper()
	for index := range count {
		if _, err := self.flows[device].client.RotateRepo(self.ctx, self.repoId); err != nil {
			self.t.Fatalf("%s's rotation %d: %v", device.label, index+1, err)
		}
	}
}

// KF5: however many generations a device is behind, one sync takes each in order, with its key, and writes nothing.
func TestASyncTakesEveryGenerationADeviceIsBehind(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.rotations(world.a, 20)
	b := world.flows[world.b]
	if err := b.client.SyncRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	world.requireHeld(world.first, 21, world.b)
	for generation := uint64(1); generation <= 21; generation += 1 {
		if held, poisoned, found, err := b.client.TestHeldGeneration(world.repoId, generation); err != nil || !found || held == nil || poisoned {
			t.Fatalf("generation %d after the sync: found %t, poisoned %t, %v", generation, found, poisoned, err)
		}
	}
	if writes := world.store.writeCallCount("b"); writes != 0 {
		t.Errorf("the sync made %d writes", writes)
	}
}

// A device that no delivery of the newest generation reached, its ReaderKey away when it was made, holds the generation
// without its key and asks for it late, at most once a LateAskInterval; its reads go on with what it holds. Once a
// holder delivers, its next sync takes the key. A device that was removed gets none, however it asks.
func TestADeviceWithNoDeliveryAsksLateUntilAHolderDelivers(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	a, c, x := world.flows[world.a], world.flows[world.c], world.flows[world.x]
	delete(world.store.readerKeys, world.c.id)
	world.revoke(world.x)
	second := world.stateFor()
	if err := a.client.RunPending(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}

	ask := "s:" + hex.EncodeToString(world.c.id.Bytes()) + ":2"
	for count := 0; count < 2; count += 1 {
		if err := c.client.SyncRepo(world.ctx, world.repoId); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(world.store.lateAsks, []string{ask}) {
		t.Errorf("late asks within a LateAskInterval: %v", world.store.lateAsks)
	}
	if held, poisoned, found, err := c.client.TestHeldGeneration(world.repoId, 2); err != nil || !found || held != nil || poisoned {
		t.Errorf("a generation with no delivery: found %t, poisoned %t, %v", found, poisoned, err)
	}
	if key, err := c.client.CurrentRepoKey(world.ctx, world.repoId); err != nil || key.Generation() != 1 {
		t.Errorf("a read meanwhile: %v", err)
	}
	world.advance(sidecar.DefaultGkmSettings().LateAskInterval)
	if err := c.client.SyncRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(world.store.lateAsks, []string{ask, ask}) {
		t.Errorf("late asks an interval later: %v", world.store.lateAsks)
	}

	// it publishes a ReaderKey, and a holder answers
	c.publishReaderKey()
	if err := a.client.DeliverLate(world.ctx, world.repoId, gkmHintRecipient(world.c)); err != nil {
		t.Fatal(err)
	}
	if err := c.client.SyncRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	world.requireHeld(second, 2, world.c)

	if err := x.client.SyncRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	if err := a.client.DeliverLate(world.ctx, world.repoId, gkmHintRecipient(world.x)); err != nil {
		t.Fatal(err)
	}
	if _, err := x.client.RepoKey(world.ctx, world.repoId, 2); !errors.Is(err, sidecar.ErrGkmKeyMissing) || len(world.deliveriesTo(second, 2, world.x)) != 0 {
		t.Errorf("the removed device's generation 2: %v", err)
	}
}

// KF7, gkm stopped: cached keys serve reads, a writer goes on sealing while its newest generation covers its state,
// and a removal still blocks writes; catch-up waits, and everything resumes when gkm returns.
func TestWithGkmStoppedReadsGoOnAndARemovalStillBlocksWrites(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	a := world.flows[world.a]
	b := world.flows[world.b]
	if _, err := a.client.RotateRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	if _, err := b.client.EnsureWritable(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	world.store.setDown(true)

	if key, err := b.client.CurrentRepoKey(world.ctx, world.repoId); err != nil || key.Generation() != 2 {
		t.Errorf("a read's newest key with gkm stopped: %v", err)
	}
	if key, err := b.client.RepoKey(world.ctx, world.repoId, 1); err != nil || key.Generation() != 1 {
		t.Errorf("an older generation with gkm stopped: %v", err)
	}
	if key, err := b.client.EnsureWritable(world.ctx, world.repoId); err != nil || key.Generation() != 2 {
		t.Errorf("a write with gkm stopped and every shrink covered: %v", err)
	}
	if err := b.client.SyncRepo(world.ctx, world.repoId); err == nil {
		t.Errorf("catch-up did not wait for gkm")
	}
	world.revoke(world.x)
	world.stateFor()
	if _, err := b.client.EnsureWritable(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmWait) {
		t.Fatalf("a write past a removal with gkm stopped: %v", err)
	}
	if key, err := b.client.CurrentRepoKey(world.ctx, world.repoId); err != nil || key.Generation() != 2 {
		t.Errorf("a read past a removal with gkm stopped: %v", err)
	}

	world.store.setDown(false)
	key, err := b.client.EnsureWritable(world.ctx, world.repoId)
	if err != nil || key.Generation() != 3 || key.Cause() != sidecar.GkmCauseRemove {
		t.Errorf("the write once gkm returns: %v", err)
	}
	if len(b.alarms) != 0 {
		t.Errorf("a stopped gkm alarmed: %+v", b.alarms[0])
	}
}

// The yields a page Worker's flows take (KEYS-M4-01): a catch-up of many generations and a rotation's deliveries step
// between each unit of work, and yield the thread once 50 ms have passed on the clock since the last yield.
func TestGkmFlowsYieldBetweenTheirSteps(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	for _, label := range []string{"agent a", "agent b", "agent c"} {
		world.admitAgent(label, false)
	}
	world.stateFor()
	world.rotations(world.a, 5)
	b := world.flows[world.b]
	if before := b.client.YieldStats(); before.StepCount != 0 {
		t.Fatalf("steps before any flow: %+v", before)
	}
	if err := b.client.SyncRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	if stats := b.client.YieldStats(); stats.StepCount < 5 {
		t.Errorf("a catch-up of 5 generations took %d steps", stats.StepCount)
	}
	// to b, c, p, x and the three agents
	a := world.flows[world.a]
	stepsBefore := a.client.YieldStats().StepCount
	world.rotations(world.a, 1)
	if steps := a.client.YieldStats().StepCount - stepsBefore; steps < 7 {
		t.Errorf("a rotation with 7 deliveries took %d steps", steps)
	}
}
