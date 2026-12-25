//go:build !sidecar_http && !ios_extension

package sidecar_test

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A generation that a merge carried in names its old log's group, while the pin of a device that read it names the
// repo's own. It lands between such a device's read and its second look, as a move's source or destination answers in
// part: a reader's read goes again, a depositor whose share ended waits, and neither takes the store for one that was
// rolled back, which stops its seals and its deposits for good.
func TestACarriedGenerationThatLandsUnderTheReadIsNoFork(t *testing.T) {
	world := newGkmBareFlowWorld(t, protocol.RepoKind_REPO_KIND_MAILBOX)
	driver, reader, depositor := world.flows[world.a], world.flows[world.b], world.flows[world.c]
	for _, device := range []*gkmFlowDevice{reader, depositor} {
		device.mls = nil
		device.restart()
	}
	stageMovedGkmGroup(t, world, world.stateFor(), driver, false, reader, depositor)
	driver.stateless = true
	for _, device := range []*gkmFlowDevice{reader, depositor} {
		if err := device.client.SyncRepo(world.ctx, world.repoId); err != nil {
			t.Fatalf("%s takes the carried generation: %v", device.label, err)
		}
	}
	generations := world.store.groupGenerations[world.groupId]
	landsUnder := func(device *gkmFlowDevice, route string) {
		world.store.groupGenerations[world.groupId] = nil
		world.store.plantHook(device.label, route, func() { world.store.groupGenerations[world.groupId] = generations })
	}

	landsUnder(reader, "PinnedGenerations")
	if err := reader.client.SyncRepo(world.ctx, world.repoId); err != nil {
		t.Errorf("a reader's sync the generation landed under: %v", err)
	}

	world.drop(world.c)
	world.repo.HoldersShrunkAt = world.nextPosition()
	world.stateFor()
	landsUnder(depositor, "PinnedDropKeys")
	if dropKey, err := depositor.client.DropKey(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmWait) {
		t.Errorf("a deposit the generation landed under: %+v, %v", dropKey, err)
	}
	if read, deposited := world.store.callCount("PinnedGenerations"), world.store.callCount("PinnedDropKeys"); read != 1 || deposited != 1 {
		t.Errorf("%d pinned reads of generations and %d of drop keys, want one each", read, deposited)
	}
	for _, device := range []*gkmFlowDevice{reader, depositor} {
		if len(device.alarms) != 0 || len(device.forks) != 0 {
			t.Errorf("%s: alarms %+v, forks %+v", device.label, device.alarms, device.forks)
		}
	}
}
