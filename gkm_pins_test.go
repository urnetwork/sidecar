//go:build !sidecar_http

// Pins on the fake gkm (KEYS-M2-23; R8, I-16, DESIGN-DETAILS 6.6's TestPinsNeverFall): a conflicting generation
// pin from a head, a push, a GenRotate, a store that rolled back or a HeadCheck peer raises head_alarm with both
// values, is reported as a fork and stops sealing until the chain extends the pin; and HeadCheck's heads answer from
// memory, for repos both peers read.

package sidecar_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// TestPinsNeverFall, against a peer: a second commitment at this device's generation, shown by a head or a
// push, forks; sealing stops while its own rotation, which only shrinks exposure, still runs, and the pin's move to
// the next generation lifts the stop. A lower generation it holds is compared too, one it agrees with and a higher
// one raise nothing.
func TestAConflictingGenerationPinForksAndStopsSealing(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	b := world.flows[world.b]
	peerId := world.c.id
	agreed := world.gen1.key.GenHead()
	if standing, err := b.client.ObserveGenHead(world.repoId, agreed, &peerId); err != nil || standing != sidecar.GkmPinAgrees {
		t.Fatalf("the same pin: %d %v", standing, err)
	}
	ahead := &protocol.GenHead{GroupId: world.groupId.Bytes(), Generation: 2, Commitment: bytes.Repeat([]byte{2}, 32)}
	if standing, err := b.client.ObserveGenHead(world.repoId, ahead, &peerId); err != nil || standing != sidecar.GkmPinAhead {
		t.Fatalf("a higher pin: %d %v", standing, err)
	}
	if standing, err := b.client.ObserveGenHead(sidecar.NewId(), agreed, &peerId); err != nil || standing != sidecar.GkmPinUnheld {
		t.Fatalf("a repo this device holds nothing of: %d %v", standing, err)
	}
	if len(b.alarms) != 0 || len(b.forks) != 0 {
		t.Fatalf("an agreeing or higher pin alarmed")
	}

	forked := &protocol.GenHead{GroupId: world.groupId.Bytes(), Generation: 1, Commitment: bytes.Repeat([]byte{9}, 32)}
	if standing, err := b.client.ObserveGenHead(world.repoId, forked, &peerId); err != nil || standing != sidecar.GkmPinForked {
		t.Fatalf("a second commitment at this device's generation: %d %v", standing, err)
	}
	if len(b.alarms) != 1 || b.alarms[0].Kind != sidecar.GkmAlarmHead || b.alarms[0].SidecarId != peerId || b.alarms[0].Reason != sidecar.GkmRefusalFork {
		t.Fatalf("the alarm: %+v", b.alarms)
	}
	local := &protocol.GenHead{}
	if len(b.forks) != 1 || b.forks[0].Kind != sidecar.HeadForkGen || b.forks[0].GroupId != world.groupId || b.forks[0].PeerId == nil || *b.forks[0].PeerId != peerId ||
		proto.Unmarshal(b.forks[0].Local, local) != nil || !proto.Equal(local, agreed) {
		t.Fatalf("the fork's report: %+v", b.forks)
	}
	remote := &protocol.GenHead{}
	if err := proto.Unmarshal(b.forks[0].Remote, remote); err != nil || !proto.Equal(remote, forked) {
		t.Errorf("the fork's remote value: %v", err)
	}
	if _, err := b.client.EnsureWritable(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmForked) {
		t.Fatalf("a seal at a forked pin: %v", err)
	}
	if key, err := b.client.CurrentRepoKey(world.ctx, world.repoId); err != nil || key.Generation() != 1 {
		t.Errorf("a read at a forked pin: %v", err)
	}
	// the stop survives a restart
	b.restart()
	if _, err := b.client.EnsureWritable(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmForked) {
		t.Fatalf("a seal at a forked pin after a restart: %v", err)
	}
	// a rotation never stops, and the chain it extends the pin by resumes sealing
	if _, err := b.client.RotateRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	key, err := b.client.EnsureWritable(world.ctx, world.repoId)
	if err != nil || key.Generation() != 2 {
		t.Fatalf("a seal once the chain extended the pin: %v", err)
	}
	// a lower generation this device holds: the same commitment agrees, another forks
	if standing, err := b.client.ObserveGenHead(world.repoId, agreed, nil); err != nil || standing != sidecar.GkmPinAgrees {
		t.Errorf("a lower pin it holds: %d %v", standing, err)
	}
	if standing, err := b.client.ObserveGenHead(world.repoId, forked, nil); err != nil || standing != sidecar.GkmPinForked || len(b.forks) != 2 {
		t.Errorf("a second commitment at a lower generation it holds: %d %v", standing, err)
	}
	if _, err := b.client.EnsureWritable(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmForked) {
		t.Errorf("a seal after a fork below the pin: %v", err)
	}
}

// TestPinsNeverFall, the store: gkm serving another GenRotate at this device's generation is a fork, and so is one that
// serves nothing there, or only what lies below, once a pinned read finds it holds the repo whole; the pin stays, and
// nothing the device holds changes.
func TestAStoreThatRollsBackForks(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	b := world.flows[world.b]
	key2, err := world.flows[world.a].client.RotateRepo(world.ctx, world.repoId)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.client.SyncRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	generations := world.store.groupGenerations[world.groupId]
	other := world.generation(world.first, world.a, world.gen1, sidecar.GkmCauseRequest, nil)
	for count, c := range []struct {
		name        string
		served      []*bridge.Signed
		pinnedReads int
	}{
		{name: "another GenRotate at the pinned generation", served: []*bridge.Signed{generations[0], other.signed}},
		{name: "no GenRotate at all", pinnedReads: 1},
		{name: "none at the pinned generation, the one below it alone", served: generations[:1], pinnedReads: 2},
	} {
		world.store.groupGenerations[world.groupId] = c.served
		if err := b.client.SyncRepo(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmAuthOffChain) {
			t.Fatalf("%s: %v", c.name, err)
		}
		if len(b.forks) != count+1 || b.forks[count].Kind != sidecar.HeadForkGen || (0 < len(b.forks[count].Remote)) != (c.pinnedReads == 0) {
			t.Fatalf("%s: the fork's report: %+v", c.name, b.forks)
		}
		if reads := world.store.callCount("PinnedGenerations"); reads != c.pinnedReads {
			t.Errorf("%s: %d pinned reads, want %d", c.name, reads, c.pinnedReads)
		}
		if _, pinned, err := b.client.TestPins(world.repoId); err != nil || pinned != 2 {
			t.Errorf("%s: the pin fell to %d: %v", c.name, pinned, err)
		}
		if key, _, found, err := b.client.TestHeldGeneration(world.repoId, 2); err != nil || !found || key == nil || !bytes.Equal(key.Commitment(), key2.Commitment()) {
			t.Errorf("%s: the held generation changed", c.name)
		}
	}
	if _, err := b.client.EnsureWritable(world.ctx, world.repoId); err == nil {
		t.Errorf("a seal after the store rolled back")
	}
	for _, alarm := range b.alarms {
		if alarm.Kind != sidecar.GkmAlarmHead {
			t.Errorf("an alarm that is no head_alarm: %+v", alarm)
		}
	}
}

// §6.4's alarms row, each standing fork once: a store that serves another GenRotate at this device's generation is
// refused at every sync, and alarmed at the first, and so is the same value a peer shows. A store that then serves
// nothing there is another fork, and so is one at the pin the chain moved to since.
func TestAStandingKeyForkIsAlarmedOnce(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	b := world.flows[world.b]
	generations := world.store.groupGenerations[world.groupId]
	other := world.generation(world.first, world.a, nil, sidecar.GkmCauseRequest, nil)
	refused := func(served []*bridge.Signed, alarmCount int, what string) {
		t.Helper()
		world.store.groupGenerations[world.groupId] = served
		for range 3 {
			if err := b.client.SyncRepo(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmAuthOffChain) {
				t.Fatalf("%s: %v", what, err)
			}
			if _, err := b.client.EnsureWritable(world.ctx, world.repoId); err == nil {
				t.Fatalf("%s: a seal at a forked pin", what)
			}
		}
		if len(b.alarms) != alarmCount {
			t.Fatalf("%s: %d alarms, want %d: %+v", what, len(b.alarms), alarmCount, b.alarms)
		}
	}
	refused(append(generations[:0:0], other.signed), 1, "another GenRotate at the pinned generation")
	peerId := world.c.id
	if standing, err := b.client.ObserveGenHead(world.repoId, other.key.GenHead(), &peerId); err != nil || standing != sidecar.GkmPinForked || len(b.alarms) != 1 {
		t.Fatalf("a peer that shows the same value: %d %v, %d alarms", standing, err, len(b.alarms))
	}
	refused(nil, 2, "no GenRotate at the pinned generation")
	refused(append(generations[:0:0], other.signed), 2, "the first fork again")

	world.store.groupGenerations[world.groupId] = generations
	if _, err := b.client.RotateRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	if standing, err := b.client.ObserveGenHead(world.repoId, other.key.GenHead(), &peerId); err != nil || standing != sidecar.GkmPinForked || len(b.alarms) != 3 {
		t.Fatalf("the value again once the pin moved: %d %v, %d alarms", standing, err, len(b.alarms))
	}
	for _, alarm := range b.alarms {
		if alarm.Kind != sidecar.GkmAlarmHead {
			t.Errorf("an alarm that is no head_alarm: %+v", alarm)
		}
	}
}

// A move's source or destination that holds the repo in part (HOME-3, HOME-4, HOME-7, HOME-8; §10.14's pinned reads):
// it answers a sync without this device's generation, and is no rolled back store. Nothing is alarmed, no pin is
// marked, and the device seals again as soon as a store holds the repo whole. The same absence from a store that holds
// it whole is a fork, TestAStoreThatRollsBackForks.
func TestAStoreThatHoldsTheRepoInPartIsNoFork(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	b := world.flows[world.b]
	if _, err := world.flows[world.a].client.RotateRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	if err := b.client.SyncRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	generations := world.store.groupGenerations[world.groupId]
	inPart := func(what string) {
		t.Helper()
		if err := b.client.SyncRepo(world.ctx, world.repoId); !sidecar.IsGkmStatus(err, http.StatusServiceUnavailable) || errors.Is(err, sidecar.ErrGkmAuthOffChain) {
			t.Errorf("%s: %v", what, err)
		}
		if len(b.alarms) != 0 || len(b.forks) != 0 {
			t.Errorf("%s alarmed: %+v %+v", what, b.alarms, b.forks)
		}
	}
	world.store.inPart = true
	world.store.groupGenerations[world.groupId] = nil
	inPart("no generation")
	world.store.groupGenerations[world.groupId] = generations[:1]
	inPart("the generation before the pinned one alone")

	world.store.inPart = false
	world.store.groupGenerations[world.groupId] = generations
	if err := b.client.SyncRepo(world.ctx, world.repoId); err != nil {
		t.Fatalf("a sync once the repo is whole: %v", err)
	}
	if key, err := b.client.EnsureWritable(world.ctx, world.repoId); err != nil || key.Generation() != 2 {
		t.Errorf("a seal once the repo is whole: %v", err)
	}
}

// The generation lands between the device's read and its second look: the read goes again, and nothing is alarmed.
func TestAGenerationThatLandsUnderTheReadIsNoFork(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	b := world.flows[world.b]
	generations := world.store.groupGenerations[world.groupId]
	world.store.groupGenerations[world.groupId] = nil
	world.store.routeHooks["b:PinnedGenerations"] = func() { world.store.groupGenerations[world.groupId] = generations }
	if err := b.client.SyncRepo(world.ctx, world.repoId); err != nil {
		t.Fatalf("a sync the generation landed under: %v", err)
	}
	if len(b.alarms) != 0 || len(b.forks) != 0 || world.store.callCount("PinnedGenerations") != 1 {
		t.Errorf("alarms %+v, forks %+v, %d pinned reads", b.alarms, b.forks, world.store.callCount("PinnedGenerations"))
	}
}

// §6.4's forward read for a HeadCheck peer's generation pin: caught up when the chain gkm serves reaches it, forked
// when the chain holds another commitment there, unserved when gkm holds too little to say.
func TestCatchUpGenReadsTheChainToAPeersPin(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	a := world.flows[world.a]
	b := world.flows[world.b]
	key, err := a.client.RotateRepo(world.ctx, world.repoId)
	if err != nil {
		t.Fatal(err)
	}
	if outcome, err := b.client.CatchUpGen(world.ctx, key.GenHead()); err != nil || outcome != sidecar.HeadCheckCaughtUp {
		t.Fatalf("a peer's pin the chain reaches: %d %v", outcome, err)
	}
	if _, pinned, err := b.client.TestPins(world.repoId); err != nil || pinned != 2 {
		t.Errorf("the pin after the forward read: %d %v", pinned, err)
	}
	beyond := &protocol.GenHead{GroupId: world.groupId.Bytes(), Generation: 5, Commitment: bytes.Repeat([]byte{5}, 32)}
	if outcome, err := b.client.CatchUpGen(world.ctx, beyond); err != nil || outcome != sidecar.HeadCheckCatchUpUnserved {
		t.Errorf("a peer's pin gkm serves nothing of: %d %v", outcome, err)
	}
	unknown := &protocol.GenHead{GroupId: sidecar.NewId().Bytes(), Generation: 1, Commitment: bytes.Repeat([]byte{5}, 32)}
	if outcome, err := b.client.CatchUpGen(world.ctx, unknown); err != nil || outcome != sidecar.HeadCheckCatchUpUnserved {
		t.Errorf("a group this device holds nothing of: %d %v", outcome, err)
	}
	if len(b.alarms) != 0 {
		t.Fatalf("a forward read alarmed: %+v", b.alarms[0])
	}
	forked := &protocol.GenHead{GroupId: world.groupId.Bytes(), Generation: 2, Commitment: bytes.Repeat([]byte{9}, 32)}
	if outcome, err := b.client.CatchUpGen(world.ctx, forked); err != nil || outcome != sidecar.HeadCheckCatchUpForked {
		t.Fatalf("a peer's pin the chain does not reach: %d %v", outcome, err)
	}
	// alarmed and stopped here; the engine that asked reports the fork with its peer
	if len(b.alarms) != 1 || b.alarms[0].Kind != sidecar.GkmAlarmHead || len(b.forks) != 0 {
		t.Errorf("the forked read's alarm: %+v %+v", b.alarms, b.forks)
	}
	if _, err := b.client.EnsureWritable(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmForked) {
		t.Errorf("a seal after a forked read: %v", err)
	}
}

// HeadCheck's heads, from memory: a generation pin for each repo the peer also reads, and none for a peer that reads
// nothing.
func TestHeadsNameOnlyWhatBothPeersHold(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	agent := world.admitAgent("agent", false)
	outsider := world.admit("outsider", sidecar.NewId())
	world.stateFor()
	world.hold(agent.gkmWorldDevice, world.gen1)
	key2, err := world.flows[world.a].client.RotateRepo(world.ctx, world.repoId)
	if err != nil {
		t.Fatal(err)
	}
	b := world.flows[world.b]
	// a fresh process knows nothing until it loads its heads
	b.restart()
	if len(b.client.GenHeads(world.c.id)) != 0 {
		t.Fatalf("heads before they were loaded")
	}
	if err := b.client.LoadHeads(); err != nil {
		t.Fatal(err)
	}
	calls := len(world.store.callsOf("b"))
	for _, peer := range []*gkmWorldDevice{world.c, agent.gkmWorldDevice} {
		if genHeads := b.client.GenHeads(peer.id); len(genHeads) != 1 || !proto.Equal(genHeads[0], world.gen1.key.GenHead()) {
			t.Fatalf("the generation pins for %s, which reads the repo: %v", peer.label, genHeads)
		}
	}
	if len(b.client.GenHeads(outsider.id)) != 0 {
		t.Errorf("a pin offered to a peer that reads nothing")
	}
	if head, held := b.client.GenHead(world.groupId); !held || !proto.Equal(head, world.gen1.key.GenHead()) {
		t.Errorf("this device's generation pin by group: %v", head)
	}
	if _, held := b.client.GenHead(sidecar.NewId()); held {
		t.Errorf("a generation pin for a group it holds nothing of")
	}
	if len(world.store.callsOf("b")) != calls {
		t.Errorf("a head's read called gkm")
	}
	// a catch-up moves memory with the pin, with no reload
	if err := b.client.SyncRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	calls = len(world.store.callsOf("b"))
	if heads := b.client.GenHeads(world.a.id); len(heads) != 1 || !proto.Equal(heads[0], key2.GenHead()) {
		t.Errorf("the generation pins after a catch-up: %v", heads)
	}
	if len(world.store.callsOf("b")) != calls {
		t.Errorf("a head's read called gkm")
	}
	if err := agent.client.LoadHeads(); err != nil {
		t.Fatal(err)
	}
	if heads := agent.client.GenHeads(world.b.id); len(heads) != 1 || !proto.Equal(heads[0], world.gen1.key.GenHead()) {
		t.Errorf("an agent's heads: %v", heads)
	}
}

// A device knows from its start which groups it holds. A group whose
// repo isn't known counts as shared with somebody else, so a device alone could write nothing more in it once nobody
// confirmed its log for some days. What its keychain doesn't show yet comes with the next resync.
func TestADeviceHoldsItsHeadsFromItsStart(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	early := world.admitAgent("early", false)
	late := world.admitAgent("late", false)
	world.stateFor()
	world.hold(early.gkmWorldDevice, world.gen1)
	world.hold(late.gkmWorldDevice, world.gen1)
	attach := func(device *gkmFlowDevice) *sidecar.GkmHints {
		device.restart()
		ctx, cancel := context.WithCancel(world.ctx)
		t.Cleanup(cancel)
		hints, err := sidecar.NewGkmHints(ctx, &sidecar.GkmHintsArgs{Clock: world.clock})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(hints.Close)
		device.client.AttachHints(ctx, hints)
		return hints
	}
	attach(early)
	if head, held := early.client.GenHead(world.groupId); !held || head.GetGeneration() != 1 {
		t.Fatalf("a device that started: %v %v", head, held)
	}

	// what is in the keychain only once this device runs, as with one that was locked at the start
	name := hex.EncodeToString(world.repoId[:]) + "/pins"
	pins, err := late.secrets.Get(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := late.secrets.Delete(name); err != nil {
		t.Fatal(err)
	}
	hints := attach(late)
	if _, held := late.client.GenHead(world.groupId); held {
		t.Fatal("a group nothing was read of is held")
	}
	if err := late.secrets.Put(name, pins); err != nil {
		t.Fatal(err)
	}
	hints.Resync()
	deadline := time.After(sidecar.ScaledForTest(30 * time.Second))
	for {
		_, passed := hints.Passes()
		if _, held := late.client.GenHead(world.groupId); held {
			break
		}
		select {
		case <-passed:
		case <-deadline:
			t.Fatal("the resync did not load what the device holds")
		}
	}
}
