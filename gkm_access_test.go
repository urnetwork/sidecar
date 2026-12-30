//go:build !sidecar_http

// Key access on the fake gkm (KEYS-M2-22, §22.5's ladder walk, DESIGN-DETAILS 6.6's key-access rows): the ladder
// walked from a first wrap and from the generation a device holds, a wrong parent refused, a removed reader opening
// nothing of the next generation, EnsureWritable's steps in order with its refusals, the witness stop holding no
// rotation, and a shred's ForgetRepo.

package sidecar_test

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"net/http"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An agent that reads the repo, with its flows and a ReaderKey at gkm.
func (self *gkmFlowWorld) admitAgent(label string, write bool) *gkmFlowDevice {
	self.t.Helper()
	agent := self.admit(label, sidecar.NewId())
	self.grant(write, agent)
	return self.flow(agent)
}

// TestKeyAccessWalksTheLadderFromAnyHeldGeneration: an agent that holds nothing takes its first wrap of the newest
// generation and walks the ladder down to generation 1 through the GenRotates gkm serves; every generation then
// answers from the keychain with RK_1, so `ref` derives; a device that holds only generation 1 reaches the newer ones
// by their deliveries; a generation gkm does not hold is refused, never defaulted.
func TestKeyAccessWalksTheLadderFromAnyHeldGeneration(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	agent := world.admitAgent("agent", false)
	view := world.stateFor()
	a := world.flows[world.a]
	for generation := uint64(2); generation <= 4; generation += 1 {
		world.advance(time.Minute)
		if _, err := a.client.RotateRepo(world.ctx, world.repoId); err != nil {
			t.Fatal(err)
		}
	}

	key, err := agent.client.CurrentRepoKey(world.ctx, world.repoId)
	if err != nil {
		t.Fatal(err)
	}
	if key.Generation() != 4 || !key.HoldsFirst() || key.GroupId() != world.groupId {
		t.Fatalf("the agent's first key: generation %d, RK_1 %v", key.Generation(), key.HoldsFirst())
	}
	if _, err := key.DeriveKey(sidecar.EvsKeyPurposeRef, nil); err != nil {
		t.Errorf("ref does not derive after the walk: %v", err)
	}
	calls := world.store.callCount("Generations")
	for generation := uint64(1); generation <= 4; generation += 1 {
		held, err := agent.client.RepoKey(world.ctx, world.repoId, generation)
		if err != nil {
			t.Fatalf("generation %d: %v", generation, err)
		}
		want := world.storedGeneration(view, generation).Rotate.GetCommitment()
		if held.Generation() != generation || !bytes.Equal(held.Commitment(), want) || !held.HoldsFirst() {
			t.Errorf("generation %d from the keychain: generation %d", generation, held.Generation())
		}
	}
	if world.store.callCount("Generations") != calls {
		t.Errorf("a generation the keychain holds was read from gkm again")
	}
	if current, err := agent.client.CurrentRepoKey(world.ctx, world.repoId); err != nil || current.Generation() != 4 || world.store.callCount("Generations") != calls {
		t.Errorf("CurrentRepoKey from the keychain: %v", err)
	}
	if _, pinned, err := agent.client.TestPins(world.repoId); err != nil || pinned != 4 {
		t.Errorf("the agent's generation pin: %d %v", pinned, err)
	}
	for _, generation := range []uint64{0, 5} {
		if _, err := agent.client.RepoKey(world.ctx, world.repoId, generation); !errors.Is(err, sidecar.ErrGkmKeyMissing) {
			t.Errorf("generation %d, which gkm does not hold: %v", generation, err)
		}
	}
	// a device that holds generation 1 alone reaches generation 3 by the rotations' deliveries
	b := world.flows[world.b]
	if held, err := b.client.RepoKey(world.ctx, world.repoId, 3); err != nil || held.Generation() != 3 {
		t.Fatalf("a device's generation 3: %v", err)
	}
	if current, err := b.client.CurrentRepoKey(world.ctx, world.repoId); err != nil || current.Generation() != 4 {
		t.Errorf("a device's newest key after its refresh: %v", err)
	}
	for _, device := range []*gkmFlowDevice{agent, b} {
		if len(device.alarms) != 0 {
			t.Errorf("%s alarmed: %+v", device.label, device.alarms[0])
		}
	}
}

func TestHeldRepoKeysReadWhileSyncWaitsForGkm(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	reader := world.flows[world.c]
	world.advance(time.Minute)
	latest, err := world.flows[world.a].client.RotateRepo(t.Context(), world.repoId)
	if err != nil {
		t.Fatal(err)
	}
	if key, err := reader.client.RepoKey(t.Context(), world.repoId, latest.Generation()); err != nil || key == nil || !key.HoldsFirst() {
		t.Fatalf("the reader did not open the new generation and its first key: %v", err)
	}
	first := world.gen1.key
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	// Hold a normal sync at its first remote call while the service is unavailable: the newest form, which the
	// client reads through LatestMigrationForm where the API has it (serviceForm), as the fake does.
	world.store.setDown(true)
	called := make(chan struct{})
	resume := make(chan struct{})
	synced := make(chan struct{})
	world.store.plantHook(reader.label, "LatestMigrationForm", func() {
		close(called)
		<-resume
	})
	var work sync.WaitGroup
	defer func() {
		close(resume)
		work.Wait()
	}()
	work.Go(func() {
		defer close(synced)
		_ = reader.client.SyncRepo(ctx, world.repoId)
	})
	select {
	case <-called:
	case <-synced:
		t.Fatal("the sync returned before asking GKM for the repo's forms")
	case <-ctx.Done():
		t.Fatal("the sync did not reach GKM")
	}
	calls := world.store.callsOf(reader.label)

	type keyResult struct {
		key *sidecar.EvsRepoKey
		err error
	}
	current := make(chan keyResult, 1)
	byGeneration := make(chan keyResult, 1)
	work.Go(func() {
		key, err := reader.client.CurrentRepoKey(ctx, world.repoId)
		current <- keyResult{key: key, err: err}
	})
	work.Go(func() {
		key, err := reader.client.RepoKey(ctx, world.repoId, first.Generation())
		byGeneration <- keyResult{key: key, err: err}
	})
	for _, read := range []struct {
		name   string
		result <-chan keyResult
		want   *sidecar.EvsRepoKey
	}{
		{name: "current", result: current, want: latest},
		{name: "by generation", result: byGeneration, want: first},
	} {
		select {
		case result := <-read.result:
			if result.err != nil || result.key == nil || result.key.RepoId() != world.repoId ||
				result.key.GroupId() != world.groupId || result.key.Generation() != read.want.Generation() ||
				!result.key.HoldsFirst() || !bytes.Equal(result.key.Commitment(), read.want.Commitment()) {
				t.Fatalf("%s key was not the opened generation: %v", read.name, result.err)
			}
		case <-ctx.Done():
			t.Fatalf("%s held key read waited on the in-flight GKM sync: %v", read.name, ctx.Err())
		}
	}
	if !slices.Equal(world.store.callsOf(reader.label), calls) {
		t.Fatal("reading held keys sent another request to GKM")
	}
}

// A caller that asks for a key this device does not hold waits for the repo's flow under way, but no longer than it means
// to wait: gkm may leave that flow without an answer for as long as it likes.
func TestARepoKeyNotHeldWaitsNoLongerThanItsCaller(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	agent := world.admitAgent("agent", false)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	called, resume := make(chan struct{}), make(chan struct{})
	world.store.plantHook(agent.label, "LatestMigrationForm", func() {
		close(called)
		<-resume
	})
	var work sync.WaitGroup
	defer func() {
		close(resume)
		work.Wait()
	}()
	work.Go(func() { _ = agent.client.SyncRepo(ctx, world.repoId) })
	select {
	case <-called:
	case <-ctx.Done():
		t.Fatal("the sync did not reach GKM")
	}

	ended, end := context.WithCancel(ctx)
	end()
	answers := make(chan error, 2)
	work.Go(func() {
		_, err := agent.client.CurrentRepoKey(ended, world.repoId)
		answers <- err
	})
	work.Go(func() {
		_, err := agent.client.RepoKey(ended, world.repoId, 1)
		answers <- err
	})
	for range 2 {
		select {
		case err := <-answers:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("a key asked for by a caller that gave up: %v", err)
			}
		case <-ctx.Done():
			t.Fatal("a caller that gave up still waits for the sync")
		}
	}
}

// A wrong C_g in the ladder: gkm serves, at gen/2, a validly signed statement that is not generation 3's parent.
// The generation the delivery opened is held, alarmed as one that does not chain, and never sealed to; the walk
// opens nothing through the wrong parent and keeps nothing of it.
func TestKeyAccessRefusesAParentThatIsNotItsChilds(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	agent := world.admitAgent("agent", true)
	view := world.stateFor()
	a := world.flows[world.a]
	for generation := uint64(2); generation <= 3; generation += 1 {
		world.advance(time.Minute)
		if _, err := a.client.RotateRepo(world.ctx, world.repoId); err != nil {
			t.Fatal(err)
		}
	}
	// another generation 2 by the same rotator, with another RK
	other := world.generation(view, world.a, world.gen1, sidecar.GkmCauseRequest, nil)
	world.store.groupGenerations[world.groupId][1] = other.signed

	// a generation this device refused is no current one, or a removed reader that it was made for would count as one that
	// still reaches the repo; what others sealed to it is read by its number
	if key, err := agent.client.CurrentRepoKey(world.ctx, world.repoId); key != nil || !errors.Is(err, sidecar.ErrGkmUnavailable) {
		t.Fatalf("the current key of a device that refused the one generation it opened: %v", err)
	}
	key, err := agent.client.RepoKey(world.ctx, world.repoId, 3)
	if err != nil || key.Generation() != 3 || key.HoldsFirst() {
		t.Fatalf("the generation the delivery opened, with no RK_1 reached: %v", err)
	}
	if _, poisoned, found, err := agent.client.TestHeldGeneration(world.repoId, 3); err != nil || !found || !poisoned {
		t.Errorf("a generation that does not chain on what gkm serves below it is not held as poisoned")
	}
	if len(agent.alarms) != 1 || agent.alarms[0].Kind != sidecar.GkmAlarmRefused || agent.alarms[0].Reason != sidecar.GkmRefusalChain || agent.alarms[0].Generation != 3 {
		t.Errorf("the alarm: %+v", agent.alarms)
	}
	for count := 0; count < 2; count += 1 {
		if _, err := agent.client.RepoKey(world.ctx, world.repoId, 2); !errors.Is(err, sidecar.ErrGkmAuthentication) {
			t.Errorf("generation 2 behind a wrong parent: %v", err)
		}
	}
	if _, _, found, _ := agent.client.TestHeldGeneration(world.repoId, 2); found {
		t.Errorf("a parent that does not chain was kept")
	}
	if _, err := key.DeriveKey(sidecar.EvsKeyPurposeRef, nil); !errors.Is(err, sidecar.ErrGkmKeyMissing) {
		t.Errorf("ref derived with no RK_1: %v", err)
	}
	// nothing is sealed to it: the writer's rotation past it is refused its claim here, so it waits
	world.store.refuseTimes("ClaimGeneration", http.StatusForbidden, 2)
	if _, err := agent.client.EnsureWritable(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmWait) {
		t.Errorf("EnsureWritable on a poisoned generation: %v", err)
	}
}

// A removed reader opens nothing of the next generation: it keeps what it held, judges gen/2 as any member does, and
// finds no delivery to its key, while every device that still reads has one.
func TestARemovedReaderOpensNothingOfTheNextGeneration(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	a := world.flows[world.a]
	x := world.flows[world.x]
	world.revoke(world.x)
	world.stateFor()

	key, err := a.client.EnsureWritable(world.ctx, world.repoId)
	if err != nil {
		t.Fatal(err)
	}
	if key.Generation() != 2 || key.Cause() != sidecar.GkmCauseRemove {
		t.Fatalf("the generation after the removal: %d, cause %d", key.Generation(), key.Cause())
	}
	// a writer behind the rotation takes it by its delivery in one call
	if behind, err := world.flows[world.b].client.EnsureWritable(world.ctx, world.repoId); err != nil || behind.Generation() != 2 {
		t.Fatalf("a writer behind the rotation: %v", err)
	}
	if err := x.client.SyncRepo(world.ctx, world.repoId); err != nil {
		t.Fatalf("the removed device's sync: %v", err)
	}
	if _, err := x.client.RepoKey(world.ctx, world.repoId, 2); !errors.Is(err, sidecar.ErrGkmKeyMissing) {
		t.Errorf("the removed reader's generation 2: %v", err)
	}
	if held, _, found, err := x.client.TestHeldGeneration(world.repoId, 2); err != nil || !found || held != nil {
		t.Errorf("the removed reader holds a key of generation 2")
	}
	if current, err := x.client.CurrentRepoKey(world.ctx, world.repoId); err != nil || current.Generation() != 1 {
		t.Errorf("what it held before its removal: %v", err)
	}
	want := map[string]sidecar.GkmDeliveryKind{"s:b": sidecar.GkmDeliveryStaged, "s:c": sidecar.GkmDeliveryStaged, "s:p": sidecar.GkmDeliveryStaged}
	if recipients := world.deliveryRecipients(2); !maps.Equal(recipients, want) {
		t.Errorf("deliveries of generation 2: %v", recipients)
	}
}

// EnsureWritable's steps in order on a fake clock. A writer rotates once with cause REMOVE for a removal, its new
// reader among the recipients; 30 days on it rotates with cause SCHEDULE; while gkm refuses its claim it refuses to
// answer a key any non-reader holds, with no gate of evs's in the way; a reader and a read_only device are no writers.
func TestEnsureWritableRotatesThenRefuses(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	a := world.flows[world.a]
	world.revoke(world.x)
	d := world.admitReader("d")
	second := world.stateFor()

	key, err := a.client.EnsureWritable(world.ctx, world.repoId)
	if err != nil {
		t.Fatal(err)
	}
	gen2 := world.storedGeneration(second, 2)
	if key.Generation() != 2 || !bytes.Equal(key.Commitment(), gen2.Rotate.GetCommitment()) || key.Cause() != sidecar.GkmCauseRemove {
		t.Fatalf("the key after a removal: generation %d, cause %d", key.Generation(), key.Cause())
	}
	if world.store.callCount("ClaimGeneration") != 1 {
		t.Errorf("%d claims for one removal", world.store.callCount("ClaimGeneration"))
	}
	want := map[string]sidecar.GkmDeliveryKind{
		"s:b": sidecar.GkmDeliveryStaged, "s:c": sidecar.GkmDeliveryStaged, "s:d": sidecar.GkmDeliveryStaged, "s:p": sidecar.GkmDeliveryStaged,
	}
	if recipients := world.deliveryRecipients(2); !maps.Equal(recipients, want) {
		t.Errorf("deliveries of generation 2: %v", recipients)
	}
	// nothing more is due: the same generation, and nothing written
	if again, err := a.client.EnsureWritable(world.ctx, world.repoId); err != nil || again.Generation() != 2 || world.store.callCount("ClaimGeneration") != 1 {
		t.Errorf("a second call with nothing pending: %v", err)
	}

	// 30 days on: SCHEDULE
	world.advance(30*24*time.Hour + time.Second)
	key, err = a.client.EnsureWritable(world.ctx, world.repoId)
	if err != nil {
		t.Fatal(err)
	}
	if key.Generation() != 3 || key.Cause() != sidecar.GkmCauseSchedule {
		t.Errorf("the key 30 days on: generation %d, cause %d", key.Generation(), key.Cause())
	}

	// a shrink gkm will not let this device rotate past: the key a non-reader holds is refused
	world.revoke(world.c)
	world.stateFor()
	world.store.refuseTimes("ClaimGeneration", http.StatusForbidden, 2)
	if _, err := a.client.EnsureWritable(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmWait) {
		t.Fatalf("a key a non-reader holds: %v", err)
	}
	if world.store.newestGeneration(world.groupId) != 3 {
		t.Fatalf("a refused claim stands")
	}
	key, err = a.client.EnsureWritable(world.ctx, world.repoId)
	if err != nil || key.Generation() != 4 || key.Cause() != sidecar.GkmCauseRemove {
		t.Errorf("the key once the claim is taken: %v", err)
	}

	// no writer: a reader, and a read_only device whatever its grant
	if _, err := world.flows[d].client.EnsureWritable(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmNotWriter) {
		t.Errorf("a reader's EnsureWritable: %v", err)
	}
	world.grant(true, world.p)
	world.stateFor()
	if _, err := world.flows[world.p].client.EnsureWritable(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmNotWriter) {
		t.Errorf("a read_only device's EnsureWritable: %v", err)
	}
}

// The config repo's heads are its writers' alone, and every member's device files statements, whose sealed bodies go
// under its generation: EnsureSealable gives a device that writes no head the key, rotated past whoever was removed, and
// gives none to a read_only or a removed device, nor in any other repo.
func TestAMembersDeviceSealsItsStatementsInTheConfigAndWritesNoHead(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_CONFIG)
	// it reads the config and writes none of it
	c := world.flows[world.c]
	if _, err := c.client.EnsureWritable(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmNotWriter) {
		t.Fatalf("a config head by a device that writes none: %v", err)
	}
	if key, err := c.client.EnsureSealable(world.ctx, world.repoId); err != nil || key.Generation() != 1 {
		t.Fatalf("a statement of the same device: %v", err)
	}
	if key, err := world.flows[world.a].client.EnsureSealable(world.ctx, world.repoId); err != nil || key.Generation() != 1 {
		t.Errorf("a statement of a config writer: %v", err)
	}
	if _, err := world.flows[world.p].client.EnsureSealable(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmNotWriter) {
		t.Errorf("a statement of a read_only device: %v", err)
	}

	// what the removed device holds is never what the next statement goes under
	world.revoke(world.x)
	world.stateFor()
	if key, err := c.client.EnsureSealable(world.ctx, world.repoId); err != nil || key.Generation() != 2 || key.Cause() != sidecar.GkmCauseRemove {
		t.Fatalf("a statement after a removal: %v", err)
	}
	if _, err := world.flows[world.x].client.EnsureSealable(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmNotWriter) {
		t.Errorf("a statement of the removed device: %v", err)
	}

	general := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	if _, err := general.flows[general.c].client.EnsureSealable(general.ctx, general.repoId); !errors.Is(err, sidecar.ErrGkmNotWriter) {
		t.Errorf("a reader of another repo: %v", err)
	}
}

// A repo's folder rules, which a config writer may set in a repo that they only read: sealed under what covers every
// removal. The reader's device rotates nothing and waits for a writer's; a removed or a read_only device gets no key.
func TestARepoReadersFolderRulesWaitForAWriterAfterARemoval(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	c := world.flows[world.c]
	if key, err := c.client.EnsureRulesSealable(world.ctx, world.repoId); err != nil || key.Generation() != 1 {
		t.Fatalf("a reader's folder rules: %v", err)
	}
	world.revoke(world.x)
	world.stateFor()
	if _, err := c.client.EnsureRulesSealable(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmWait) {
		t.Fatalf("a reader's folder rules under a key that a removed device holds: %v", err)
	}
	if claims := world.store.callCount("ClaimGeneration"); claims != 0 {
		t.Fatalf("the reader made %d claims", claims)
	}
	if key, err := world.flows[world.a].client.EnsureRulesSealable(world.ctx, world.repoId); err != nil || key.Generation() != 2 {
		t.Fatalf("a writer's folder rules after a removal: %v", err)
	}
	if key, err := c.client.EnsureRulesSealable(world.ctx, world.repoId); err != nil || key.Generation() != 2 {
		t.Fatalf("a reader's folder rules once a writer rotated: %v", err)
	}
	for _, device := range []*gkmWorldDevice{world.x, world.p} {
		if _, err := world.flows[device].client.EnsureRulesSealable(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmNotWriter) {
			t.Errorf("%s's folder rules: %v", device.label, err)
		}
	}
}

// An agents' enclave reads the config and writes none of its heads, and its own address still seals to the newest
// generation (owner decision 737). It rotates nothing, so past a shrink it waits for a writer's rotation.
func TestEnsureSealableSealsAnEnclavesOwnConfigStatements(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_CONFIG)
	enclave := world.admitEnclaveSigner()
	world.grant(false, enclave)
	world.stateFor()
	client := world.hold(enclave, world.gen1).client
	if key, err := client.EnsureSealable(world.ctx, world.repoId); err != nil || key.Generation() != 1 {
		t.Fatalf("the enclave's key of the config: %v", err)
	}
	if _, err := client.EnsureWritable(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmNotWriter) {
		t.Fatalf("a config head by the enclave: %v", err)
	}

	world.revoke(world.c)
	world.stateFor()
	if _, err := client.EnsureSealable(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmWait) {
		t.Fatalf("a key a revoked device holds: %v", err)
	}
	if claims := world.store.callCount("ClaimGeneration"); claims != 0 {
		t.Fatalf("the enclave made %d claims", claims)
	}
	if _, err := world.flows[world.a].client.EnsureWritable(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	if key, err := client.EnsureSealable(world.ctx, world.repoId); err != nil || key.Generation() != 2 {
		t.Fatalf("the enclave's key once a writer rotated: %v", err)
	}

	enclave.row.Capabilities |= uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
	world.stateFor()
	if _, err := client.EnsureSealable(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmNotWriter) {
		t.Fatalf("a read_only reader of the config: %v", err)
	}
}

// EnsureWritable acts only on the newest generation: a writer behind another's rotation takes the winner by its
// delivery and rotates nothing; an agent writer with no delivery of the newest is refused, never answered the
// older key it holds, and asks for a late one.
func TestEnsureWritableAnswersOnlyTheNewestGeneration(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	agent := world.admit("agent", sidecar.NewId())
	world.grant(true, agent)
	world.stateFor()
	writer := world.hold(agent, world.gen1)
	// its ReaderKey is not at gkm when the rotation stages its deliveries
	delete(world.store.readerKeys, agent.id)
	a := world.flows[world.a]
	b := world.flows[world.b]
	world.advance(time.Minute)
	if _, err := a.client.RotateRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}

	key, err := b.client.EnsureWritable(world.ctx, world.repoId)
	if err != nil {
		t.Fatal(err)
	}
	if key.Generation() != 2 || world.store.newestGeneration(world.groupId) != 2 {
		t.Errorf("a writer behind a rotation: generation %d, gkm at %d", key.Generation(), world.store.newestGeneration(world.groupId))
	}
	if _, err := writer.client.EnsureWritable(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmKeyMissing) {
		t.Fatalf("a writer with no delivery of the newest generation: %v", err)
	}
	if len(world.store.lateAsks) != 1 || world.store.newestGeneration(world.groupId) != 2 {
		t.Errorf("late asks %v, gkm at generation %d", world.store.lateAsks, world.store.newestGeneration(world.groupId))
	}
	if current, err := writer.client.CurrentRepoKey(world.ctx, world.repoId); err != nil || current.Generation() != 1 {
		t.Errorf("reads go on with what it holds: %v", err)
	}
}

// A write asks gkm for the generations once where nothing is due (DUE-18), a member device's as well as an agent's: the
// pending work it runs goes on with what the write took. A rotation that lands after that read still counts: gkm
// refuses the claim it outran, and the write takes the new generation and seals to it.
func TestEnsureWritableTakesTheGenerationsOnce(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	agent := world.admit("agent", sidecar.NewId())
	world.grant(true, agent)
	world.stateFor()
	for _, writer := range []*gkmFlowDevice{world.flows[world.a], world.hold(agent, world.gen1)} {
		before := world.store.callCount("Generations")
		if key, err := writer.client.EnsureWritable(world.ctx, world.repoId); err != nil || key.Generation() != 1 {
			t.Fatalf("%s's write: %v", writer.label, err)
		}
		if reads := world.store.callCount("Generations") - before; reads != 1 {
			t.Errorf("%s's write asked for the generations %d times", writer.label, reads)
		}
	}

	outran, agentFlow := newGkmRevokedWorld(t)
	a := outran.flows[outran.a]
	outran.store.plantHook("a", "ClaimGeneration", func() {
		if err := agentFlow.client.RunPending(outran.ctx, outran.repoId); err != nil {
			t.Errorf("the agent's rotation: %v", err)
		}
	})
	key, err := a.client.EnsureWritable(outran.ctx, outran.repoId)
	if err != nil {
		t.Fatal(err)
	}
	gen2 := outran.storedGeneration(outran.log.Tip(), 2)
	if key.Generation() != 2 || gen2.SignerId != agentFlow.id || !bytes.Equal(key.Commitment(), gen2.Rotate.GetCommitment()) ||
		outran.store.newestGeneration(outran.groupId) != 2 {
		t.Errorf("the write's key is of generation %d, gkm at %d", key.Generation(), outran.store.newestGeneration(outran.groupId))
	}
	if len(a.alarms) != 0 {
		t.Errorf("a write that was outrun alarmed: %+v", a.alarms[0])
	}
}

// The witness stop never holds a rotation (owner decision 129): with sealing stopped, EnsureWritable still claims the
// REMOVE generation, and only then refuses the key.
func TestTheWitnessStopHoldsNoRotation(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	a := world.flows[world.a]
	asked := []sidecar.Id{}
	a.sealAllowed = func(groupId sidecar.Id) error {
		asked = append(asked, groupId)
		return sidecar.ErrHeadStop
	}
	world.revoke(world.x)
	world.stateFor()

	if _, err := a.client.EnsureWritable(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrHeadStop) {
		t.Fatalf("a stopped seal: %v", err)
	}
	if gen2 := world.storedGeneration(world.log.Tip(), 2); sidecar.GkmCause(gen2.Rotate.GetCause()) != sidecar.GkmCauseRemove {
		t.Errorf("the stop held the rotation: cause %d", gen2.Rotate.GetCause())
	}
	if len(asked) != 1 || asked[0] != world.groupId {
		t.Errorf("SealAllowed asked %v", asked)
	}
	a.sealAllowed = nil
	if key, err := a.client.EnsureWritable(world.ctx, world.repoId); err != nil || key.Generation() != 2 {
		t.Errorf("the key once the stop lifts: %v", err)
	}
}

// A device that was given no key of its person's vault yet says so while another of their devices that held it stands.
// Where no such device is left it says that instead, once a look half a minute after the first still finds none: the key
// may be lost, and opening another device wouldn't help. It says neither where gkm is out of reach.
func TestAVaultsMissingKeyIsNamedWhileAnotherDeviceThatHeldItStands(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(world *gkmFlowWorld)
		reason string
	}{
		{name: "another device that held it stands", change: func(world *gkmFlowWorld) {}, reason: sidecar.RecordVaultWaitingKey},
		{name: "gkm is out of reach", change: func(world *gkmFlowWorld) { world.store.setDown(true) }},
		{name: "that device was removed", change: func(world *gkmFlowWorld) { world.revoke(world.a) }, reason: sidecar.RecordVaultWaitingKeyNoDevice},
		{name: "no other device is known to have held it", change: func(world *gkmFlowWorld) { world.repo.Admins = nil }, reason: sidecar.RecordVaultWaitingKeyNoDevice},
		{name: "gkm is out of reach and that device was removed", change: func(world *gkmFlowWorld) {
			world.revoke(world.a)
			world.store.setDown(true)
		}},
		{name: "another person's vault", change: func(world *gkmFlowWorld) { world.repo.OwnerMemberId = sidecar.NewId().Bytes() }},
	} {
		world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_VAULT)
		world.repo.OwnerMemberId = world.memberId.Bytes()
		world.repo.Admins = []*protocol.AclRepoAdminRow{{SidecarId: world.a.id.Bytes(), Signer: world.a.id.Bytes(), At: world.a.row.GetAdmittedAt()}}
		// nobody has given it the key
		phone := world.admitReader("phone")
		world.grant(true, phone)
		for _, device := range world.devices {
			world.repo.ConsentedSidecarIds = append(world.repo.ConsentedSidecarIds, device.id.Bytes())
		}
		c.change(world)
		world.stateFor()
		client := world.flows[phone].client
		waited := time.Duration(0)
		// the second answer comes with what the first kept of gkm's generations
		for _, wait := range []time.Duration{0, 29 * time.Second, time.Second} {
			world.clock.Advance(wait)
			waited += wait
			reason := c.reason
			if reason == sidecar.RecordVaultWaitingKeyNoDevice && waited < 30*time.Second {
				reason = sidecar.RecordVaultWaitingKey
			}
			_, current := client.CurrentRepoKey(world.ctx, world.repoId)
			_, first := client.RepoKey(world.ctx, world.repoId, 1)
			_, write := client.EnsureWritable(world.ctx, world.repoId)
			for call, err := range map[string]error{"CurrentRepoKey": current, "RepoKey": first, "EnsureWritable": write} {
				if err == nil || sidecar.RecordVaultWaitingReason(err) != reason {
					t.Errorf("%s, %s after %s: %q for %v", c.name, call, waited, sidecar.RecordVaultWaitingReason(err), err)
				}
			}
			if !errors.Is(current, sidecar.ErrGkmUnavailable) {
				t.Errorf("%s: %v", c.name, current)
			}
		}
	}
}

// §11.12's shred: ForgetRepo drops the repo's keys, GenRotates and pins, and nothing of the repo answers from the
// keychain after.
func TestForgetRepoDropsEveryRecord(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	a := world.flows[world.a]
	b := world.flows[world.b]
	if _, err := a.client.RotateRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	if _, err := b.client.RepoKey(world.ctx, world.repoId, 2); err != nil {
		t.Fatal(err)
	}
	if err := b.client.LoadHeads(); err != nil {
		t.Fatal(err)
	}
	if _, held := b.client.GenHead(world.groupId); !held {
		t.Fatal("no generation pin before the shred")
	}

	if err := b.client.ForgetRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	if names, err := b.secrets.List(""); err != nil || len(names) != 0 {
		t.Errorf("records left after the shred: %v %v", names, err)
	}
	if _, held := b.client.GenHead(world.groupId); held {
		t.Errorf("a generation pin answers after the shred")
	}
	world.store.setDown(true)
	if _, err := b.client.RepoKey(world.ctx, world.repoId, 1); err == nil {
		t.Errorf("a key answered after the shred")
	}
	if _, err := b.client.CurrentRepoKey(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmUnavailable) {
		t.Errorf("CurrentRepoKey after the shred: %v", err)
	}
}

// A process that does not hold the network's state, a page Worker without the Web Lock, runs no flow: every
// call refuses.
func TestAProcessWithoutTheStateRunsNoFlow(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	b := world.flows[world.b]
	b.stateless = true
	if _, err := b.client.CurrentRepoKey(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmUnavailable) {
		t.Errorf("CurrentRepoKey: %v", err)
	}
	if _, err := b.client.EnsureWritable(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmUnavailable) {
		t.Errorf("EnsureWritable: %v", err)
	}
	if err := b.client.SyncRepo(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmUnavailable) {
		t.Errorf("SyncRepo: %v", err)
	}
	if err := b.client.ForgetRepo(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmUnavailable) {
		t.Errorf("ForgetRepo: %v", err)
	}
	if len(world.store.callsOf("b")) != 0 {
		t.Errorf("a stateless process called gkm")
	}
	b.stateless = false
	if key, err := b.client.CurrentRepoKey(world.ctx, world.repoId); err != nil || key.Generation() != 1 {
		t.Errorf("the holder's CurrentRepoKey: %v", err)
	}
}

// A repo that somebody deletes for good is forgotten by each device that held its keys, with nobody asking it to: as the
// deletion reaches it, and at its next start where it was cut off before that.
func TestADeviceForgetsARepoThatWasDeletedForGood(t *testing.T) {
	for _, starts := range []bool{false, true} {
		world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
		b := world.flows[world.b]
		if _, err := b.client.RepoKey(world.ctx, world.repoId, 1); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(world.ctx)
		defer cancel()
		hints, err := sidecar.NewGkmHints(ctx, &sidecar.GkmHintsArgs{Clock: world.clock})
		if err != nil {
			t.Fatal(err)
		}
		defer hints.Close()
		if !starts {
			b.client.AttachHints(ctx, hints)
		}
		world.repo.Deletion = &protocol.AclRepoDeletionRow{
			DeletionId: sidecar.NewId().Bytes(), Now: true, DeletedAt: world.nextPosition(), DeletedTimeMs: world.now.UnixMilli(), Signer: world.a.id.Bytes(),
		}
		world.stateFor()
		if starts {
			if names, err := b.secrets.List(""); err != nil || len(names) == 0 {
				t.Fatalf("nothing held before the start: %v", err)
			}
			b.client.AttachHints(ctx, hints)
		}
		for deadline := time.Now().Add(30 * time.Second); ; runtime.Gosched() {
			names, err := b.secrets.List("")
			if err != nil {
				t.Fatal(err)
			}
			if len(names) == 0 {
				break
			}
			if deadline.Before(time.Now()) {
				t.Fatalf("starts %t: still held: %v", starts, names)
			}
		}
	}
}
