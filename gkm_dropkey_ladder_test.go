//go:build !sidecar_http

// §10.5's depositor rule over a ladder it cannot read in one answer, and over one a merge carried in (§10.14's drop-key
// row, 64 GenRotates an answer; §10.5's merge row, D-KEYS-29). A depositor reads neither forms nor keys, so all it has
// is the GenRotates: from its pin, or from generation 1 with none pinned, it follows the chain however far back that
// lies, and it waits at a generation signed in another store's log until a writer rotates past it here.

package sidecar_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// count more generations at view on top of parent, a second apart, each with a drop key.
func (self *gkmFlowWorld) dropLadder(view sidecar.GkmAuthView, parent *gkmWorldGeneration, count int) []*gkmWorldGeneration {
	self.t.Helper()
	start := self.now
	self.advance(time.Duration(count+1) * time.Second)
	generations := []*gkmWorldGeneration{}
	for index := 0; index < count; index += 1 {
		parent = self.generation(view, self.a, parent, sidecar.GkmCauseRequest, func(args *sidecar.GkmGenerationArgs) {
			args.Time = start.Add(time.Duration(index+1) * time.Second)
			args.DropNotAfter = args.Time.Add(sidecar.DefaultGkmSettings().DropKeyLifetime)
		})
		generations = append(generations, parent)
	}
	return generations
}

// More rotations than one drop-key answer carries, as a repo whose readers come and go makes within weeks. A depositor
// new to the repo follows the chain from generation 1, and one whose pin lies further back than an answer reaches from
// that pin, page by page; each deposits to the newest and pins it.
func TestADepositorSealsPastALadderLongerThanOneAnswer(t *testing.T) {
	world, away := newGkmDropWorld(t)
	if dropKey, err := away.client.DropKey(world.ctx, world.repoId); err != nil || dropKey.Generation != 2 {
		t.Fatalf("the depositor's pin: %+v, %v", dropKey, err)
	}
	key2, _, found, err := world.flows[world.a].client.TestHeldGeneration(world.repoId, 2)
	if err != nil || !found || key2 == nil {
		t.Fatalf("the writer's generation 2: %v", err)
	}
	ladder := world.dropLadder(world.log.Tip(), &gkmWorldGeneration{key: key2}, 2*gkmFakeDropKeyMaxCount+3)
	for _, generation := range ladder {
		world.store.groupGenerations[world.groupId] = append(world.store.groupGenerations[world.groupId], generation.signed)
	}
	newest := ladder[len(ladder)-1].rotate
	fresh := world.flow(world.admit("fresh depositor", sidecar.NewId()))
	world.stateFor()

	for _, test := range []struct {
		label     string
		depositor *gkmFlowDevice
		routes    []string
	}{
		{label: "a depositor with no pin", depositor: fresh, routes: []string{"DropKeys", "DropKeysFrom"}},
		{label: "a depositor pinned below the answer", depositor: away, routes: []string{"DropKeys", "DropKeysFrom"}},
	} {
		asked := len(world.store.callsOf(test.depositor.label))
		dropKey, err := test.depositor.client.DropKey(world.ctx, world.repoId)
		if err != nil {
			t.Errorf("%s: %v", test.label, err)
			continue
		}
		if dropKey.Generation != newest.GetGeneration() || !bytes.Equal(dropKey.Commitment, newest.GetCommitment()) || !bytes.Equal(dropKey.PublicKey, newest.GetDropPublicKey()) {
			t.Errorf("%s: generation %d's drop key, want %d's", test.label, dropKey.Generation, newest.GetGeneration())
		}
		if calls := slices.Compact(slices.Clone(world.store.callsOf(test.depositor.label)[asked:])); !slices.Equal(calls, test.routes) {
			t.Errorf("%s asked gkm for %q, want %q", test.label, calls, test.routes)
		}
		if _, _, pinned, err := test.depositor.client.TestPins(world.repoId); err != nil || pinned != newest.GetGeneration() {
			t.Errorf("%s: the pin stands at %d, %v", test.label, pinned, err)
		}
		if len(test.depositor.alarms) != 0 || len(test.depositor.forks) != 0 {
			t.Errorf("%s: alarms %+v, forks %+v", test.label, test.depositor.alarms, test.depositor.forks)
		}
	}
}

// The chain from the pin is held to every link of a long ladder: one that leaves the pinned generation below what one
// answer reaches is a fork, and no drop key of it is answered.
func TestADepositorSeesAForkBelowTheNewestAnswer(t *testing.T) {
	world, depositor := newGkmDropWorld(t)
	if _, err := depositor.client.DropKey(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	second := world.log.Tip()
	other := world.generation(second, world.a, world.gen1, sidecar.GkmCauseRequest, nil)
	generations := world.store.groupGenerations[world.groupId][:2:2]
	for _, generation := range world.dropLadder(second, other, gkmFakeDropKeyMaxCount+1) {
		generations = append(generations, generation.signed)
	}
	world.store.groupGenerations[world.groupId] = generations
	if dropKey, err := depositor.client.DropKey(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmAuthOffChain) {
		t.Fatalf("a ladder that leaves the pin: %+v, %v", dropKey, err)
	}
	if _, _, pinned, err := depositor.client.TestPins(world.repoId); err != nil || pinned != 2 {
		t.Errorf("the pin moved to %d, %v", pinned, err)
	}
	if len(depositor.forks) != 1 || depositor.forks[0].Kind != sidecar.HeadForkGen {
		t.Errorf("the fork's report: %+v", depositor.forks)
	}
}

// A mailbox a merge moved in: nobody here can judge the generation it came with, so a deposit waits and nothing is
// alarmed. The mailbox's own device turns the key at its next sync, with no write of its own, since a mailbox may have
// none until mail reaches it; and from then on a depositor seals to that generation, though the one before it is
// signed by a device no log here admitted.
func TestADepositorSealsToAMergedMailboxOnceItsDeviceTurnedTheKey(t *testing.T) {
	world := newGkmBareFlowWorld(t, protocol.RepoKind_REPO_KIND_MAILBOX)
	driver, writer := world.flows[world.a], world.flows[world.b]
	writer.mls = nil
	writer.restart()
	depositor := world.flow(world.admit("depositor", sidecar.NewId()))
	destView := world.stateFor()
	_, migrationId := stageMovedGkmGroup(t, world, destView, driver, false, writer)
	world.enterMovedGkmGroup(driver, migrationId)
	driver.stateless = true

	if dropKey, err := depositor.client.DropKey(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmWait) {
		t.Fatalf("a deposit to a generation of another log: %+v, %v", dropKey, err)
	}
	if err := writer.client.SyncRepo(world.ctx, world.repoId); err != nil {
		t.Fatalf("the mailbox's device takes the carried generation: %v", err)
	}
	if dropKey, err := writer.client.DropKey(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmWait) {
		t.Fatalf("a reader's deposit to a generation of another log: %+v, %v", dropKey, err)
	}

	if err := writer.client.RenewDropKey(world.ctx, world.repoId); err != nil {
		t.Fatalf("the mailbox's device turns the key: %v", err)
	}
	if err := writer.client.RenewDropKey(world.ctx, world.repoId); err != nil || world.store.callCount("ClaimGeneration") != 1 {
		t.Fatalf("a second pass: %v, %d claims", err, world.store.callCount("ClaimGeneration"))
	}
	turned := world.storedGeneration(destView, 2)
	if turned.SignerId != writer.id || sidecar.GkmCause(turned.Rotate.GetCause()) != sidecar.GkmCauseRemove || len(turned.Rotate.GetDropPublicKey()) == 0 {
		t.Fatalf("the first rotation here: %v", turned.Rotate)
	}
	dropKey, err := depositor.client.DropKey(world.ctx, world.repoId)
	if err != nil || dropKey.Generation != 2 || !bytes.Equal(dropKey.PublicKey, turned.Rotate.GetDropPublicKey()) {
		t.Fatalf("a deposit after the first rotation here: %+v, %v", dropKey, err)
	}
	for _, device := range []*gkmFlowDevice{depositor, writer} {
		if len(device.alarms) != 0 || len(device.forks) != 0 {
			t.Errorf("%s: alarms %+v, forks %+v", device.label, device.alarms, device.forks)
		}
	}
}

// A device that took the merged mailbox's generation as a reader and whose share then ended deposits on from that pin:
// it waits for the first rotation at this store and seals to it, with the carried generation, whose signer and group are
// the old log's, taken for no fork.
func TestAReaderOfAMergedMailboxWhoseShareEndedStillDeposits(t *testing.T) {
	world := newGkmBareFlowWorld(t, protocol.RepoKind_REPO_KIND_MAILBOX)
	driver, writer, receiver := world.flows[world.a], world.flows[world.b], world.flows[world.c]
	for _, device := range []*gkmFlowDevice{writer, receiver} {
		device.mls = nil
		device.restart()
	}
	stageMovedGkmGroup(t, world, world.stateFor(), driver, false, writer, receiver)
	driver.stateless = true
	for _, device := range []*gkmFlowDevice{writer, receiver} {
		if err := device.client.SyncRepo(world.ctx, world.repoId); err != nil {
			t.Fatalf("%s takes the carried generation: %v", device.label, err)
		}
		if _, _, pinned, err := device.client.TestPins(world.repoId); err != nil || pinned != 1 {
			t.Fatalf("%s pins generation %d, %v", device.label, pinned, err)
		}
	}

	world.drop(world.c)
	world.repo.HoldersShrunkAt = world.nextPosition()
	view := world.stateFor()
	if dropKey, err := receiver.client.DropKey(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmWait) {
		t.Fatalf("a deposit to a generation of another log: %+v, %v", dropKey, err)
	}
	if err := writer.client.RenewDropKey(world.ctx, world.repoId); err != nil {
		t.Fatalf("the mailbox's device turns the key: %v", err)
	}
	turned := world.storedGeneration(view, 2)
	dropKey, err := receiver.client.DropKey(world.ctx, world.repoId)
	if err != nil || dropKey.Generation != 2 || !bytes.Equal(dropKey.PublicKey, turned.Rotate.GetDropPublicKey()) {
		t.Fatalf("a deposit after the first rotation here: %+v, %v", dropKey, err)
	}
	if _, _, pinned, err := receiver.client.TestPins(world.repoId); err != nil || pinned != 2 {
		t.Errorf("the pin did not rise: %d, %v", pinned, err)
	}
	for _, device := range []*gkmFlowDevice{receiver, writer} {
		if len(device.alarms) != 0 || len(device.forks) != 0 {
			t.Errorf("%s: alarms %+v, forks %+v", device.label, device.alarms, device.forks)
		}
	}
}
