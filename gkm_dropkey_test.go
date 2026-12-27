//go:build !sidecar_http

// §10.5's depositor rule on the fake gkm (KEYS-M2-22; DESIGN-DETAILS 6.6's TestDropKeyFollowsTheDepositorRule,
// FS-23's M2 half as a unit): a depositor that reads nothing of the repo seals only to the newest GenRotate it can
// verify and that covers its state, its pin never falls, a lapsed key waits, gkm's absence costs it nothing while
// what it holds still covers, and a writer renews a drop key with under 7 days left, at its resync and on gkm's
// pending hint.

package sidecar_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A mailbox's world with generation 2 claimed, so the newest GenRotate carries a drop key, and a depositor that is
// no reader of the repo.
func newGkmDropWorld(t *testing.T) (*gkmFlowWorld, *gkmFlowDevice) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_MAILBOX)
	depositor := world.flow(world.admit("depositor", sidecar.NewId()))
	world.stateFor()
	world.advance(time.Minute)
	if _, err := world.flows[world.a].client.RotateRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	return world, depositor
}

// TestDropKeyFollowsTheDepositorRule: the newest GenRotate's drop key, verified and pinned; after a removal the
// older, unexpired GenRotate is refused though no gate of evs's is in the way, and the REMOVE generation's key is
// answered once a writer has rotated; a lapsed drop key waits.
func TestDropKeyFollowsTheDepositorRule(t *testing.T) {
	world, depositor := newGkmDropWorld(t)
	a := world.flows[world.a]
	second := world.log.Tip()

	dropKey, err := depositor.client.DropKey(world.ctx, world.repoId)
	if err != nil {
		t.Fatal(err)
	}
	gen2 := world.storedGeneration(second, 2).Rotate
	if dropKey.Generation != 2 || dropKey.GroupId != world.groupId || dropKey.RepoId != world.repoId || !bytes.Equal(dropKey.Commitment, gen2.GetCommitment()) ||
		!bytes.Equal(dropKey.PublicKey, gen2.GetDropPublicKey()) || dropKey.NotAfter.UnixMilli() != gen2.GetDropNotAfterMs() {
		t.Fatalf("the drop key answered: generation %d", dropKey.Generation)
	}
	if _, _, pinned, err := depositor.client.TestPins(world.repoId); err != nil || pinned != 2 {
		t.Errorf("the depositor's pin: %d %v", pinned, err)
	}
	if held, _, found, err := depositor.client.TestHeldGeneration(world.repoId, 2); err != nil || !found || held != nil {
		t.Errorf("a depositor holds the GenRotate and no key: found %v", found)
	}

	// a removal: the unexpired generation 2 no longer covers this depositor's state
	world.revoke(world.x)
	world.stateFor()
	if _, err := depositor.client.DropKey(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmWait) {
		t.Fatalf("a stale, unexpired drop key after a removal: %v", err)
	}
	if _, err := a.client.EnsureWritable(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	dropKey, err = depositor.client.DropKey(world.ctx, world.repoId)
	if err != nil || dropKey.Generation != 3 {
		t.Fatalf("the drop key after the writer's rotation: %v", err)
	}
	if _, _, pinned, err := depositor.client.TestPins(world.repoId); err != nil || pinned != 3 {
		t.Errorf("the pin did not rise: %d %v", pinned, err)
	}

	// lapsed: it waits for a writer's rotation
	world.advance(sidecar.DefaultGkmSettings().DropKeyLifetime)
	if _, err := depositor.client.DropKey(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmWait) {
		t.Errorf("a lapsed drop key: %v", err)
	}
	if len(depositor.alarms) != 0 {
		t.Errorf("the depositor alarmed: %+v", depositor.alarms[0])
	}
}

// A reader whose share ended and that may still deposit, as a mail receiver may once its member withdraws their mailbox,
// goes on from the pin it kept over the depositors' route: gkm serves it the readers' ladder no more.
func TestAReaderWhoseShareEndedStillDeposits(t *testing.T) {
	world, _ := newGkmDropWorld(t)
	receiver := world.flows[world.c]
	if dropKey, err := receiver.client.DropKey(world.ctx, world.repoId); err != nil || dropKey.Generation != 2 {
		t.Fatalf("a reader's deposit: %+v, %v", dropKey, err)
	}
	if held, _, found, err := receiver.client.TestHeldGeneration(world.repoId, 2); err != nil || !found || held == nil {
		t.Fatalf("the reader opened no generation 2: found %t, %v", found, err)
	}

	world.drop(world.c)
	world.repo.HoldersShrunkAt = world.nextPosition()
	world.stateFor()
	if _, err := world.flows[world.a].client.EnsureWritable(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	asked := len(world.store.callsOf(world.c.label))
	dropKey, err := receiver.client.DropKey(world.ctx, world.repoId)
	if err != nil || dropKey.Generation != 3 {
		t.Fatalf("a deposit after the share ended: %+v, %v", dropKey, err)
	}
	// page after page of the depositors' route, and nothing of the readers'
	if calls := world.store.callsOf(world.c.label)[asked:]; !slices.Equal(slices.Compact(calls), []string{"DropKeys"}) {
		t.Errorf("the depositor asked gkm for %q", calls)
	}
	if _, _, pinned, err := receiver.client.TestPins(world.repoId); err != nil || pinned != 3 {
		t.Errorf("the pin did not rise: %d %v", pinned, err)
	}
	if held, _, found, err := receiver.client.TestHeldGeneration(world.repoId, 3); err != nil || !found || held != nil {
		t.Errorf("it holds generation 3's key after its share ended: found %t, %v", found, err)
	}
	if len(receiver.alarms) != 0 {
		t.Errorf("it alarmed: %+v", receiver.alarms[0])
	}
}

// A pin that never falls: gkm serving nothing at the depositor's pin, a generation chain rolled back, is a fork,
// alarmed and reported, and no drop key is answered; a second commitment at the pin likewise.
func TestADepositorsPinNeverFalls(t *testing.T) {
	world, depositor := newGkmDropWorld(t)
	second := world.log.Tip()
	if _, err := depositor.client.DropKey(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	generations := world.store.groupGenerations[world.groupId]

	world.store.groupGenerations[world.groupId] = generations[:1]
	if _, err := depositor.client.DropKey(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmAuthOffChain) {
		t.Fatalf("a rolled back generation chain: %v", err)
	}
	if _, _, pinned, err := depositor.client.TestPins(world.repoId); err != nil || pinned != 2 {
		t.Errorf("the pin fell: %d %v", pinned, err)
	}
	if len(depositor.alarms) != 1 || depositor.alarms[0].Kind != sidecar.GkmAlarmHead || len(depositor.forks) != 1 || depositor.forks[0].Kind != sidecar.HeadForkGen ||
		depositor.forks[0].GroupId != world.groupId {
		t.Errorf("the fork's alarm and report: %+v %+v", depositor.alarms, depositor.forks)
	}

	// another generation 2 at the pin
	other := world.generation(second, world.a, world.gen1, sidecar.GkmCauseRequest, nil)
	world.store.groupGenerations[world.groupId] = append(generations[:1:1], other.signed)
	if _, err := depositor.client.DropKey(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmAuthOffChain) {
		t.Errorf("a second commitment at the pin: %v", err)
	}
	if len(depositor.forks) != 2 || len(depositor.forks[1].Remote) == 0 {
		t.Errorf("the second fork's report: %+v", depositor.forks)
	}
	// the fork stops its deposits even once gkm serves the chain it pinned again
	world.store.groupGenerations[world.groupId] = generations
	if _, err := depositor.client.DropKey(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmForked) {
		t.Errorf("a deposit at a forked pin: %v", err)
	}
}

// A depositor's pin at a store that holds the repo in part, a move's source or destination: it alarms nothing and
// goes on sealing to the generation it holds, as while gkm is stopped, and is not stopped once a store holds the repo
// whole.
func TestADepositorCallsNoForkWhileTheRepoIsHeldInPart(t *testing.T) {
	world, depositor := newGkmDropWorld(t)
	if _, err := depositor.client.DropKey(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	generations := world.store.groupGenerations[world.groupId]
	world.store.inPart = true
	world.store.groupGenerations[world.groupId] = nil
	if dropKey, err := depositor.client.DropKey(world.ctx, world.repoId); err != nil || dropKey.Generation != 2 {
		t.Errorf("a store that holds the repo in part: %v", err)
	}
	if len(depositor.alarms) != 0 || len(depositor.forks) != 0 || world.store.callCount("PinnedDropKeys") != 1 {
		t.Errorf("alarms %+v, forks %+v, %d pinned reads", depositor.alarms, depositor.forks, world.store.callCount("PinnedDropKeys"))
	}
	world.store.inPart = false
	world.store.groupGenerations[world.groupId] = generations
	if dropKey, err := depositor.client.DropKey(world.ctx, world.repoId); err != nil || dropKey.Generation != 2 {
		t.Errorf("a deposit once the repo is whole: %v", err)
	}
}

// A GenRotate the depositor cannot verify is never sealed to: one signed by a device that is no writer is held as
// poisoned and alarmed, and a general repo's GenRotate carries no drop key at all.
func TestADepositorSealsToNothingItCannotVerify(t *testing.T) {
	world, depositor := newGkmDropWorld(t)
	second := world.log.Tip()
	gen2 := world.generation(second, world.a, world.gen1, sidecar.GkmCauseRequest, nil)
	// generation 3 by a reader that does not write, with a drop key of its own
	hostile := world.generation(second, world.c, gen2, sidecar.GkmCauseRequest, func(args *sidecar.GkmGenerationArgs) {
		args.Time = world.now.Add(time.Minute)
		args.DropNotAfter = args.Time.Add(24 * time.Hour)
	})
	world.store.groupGenerations[world.groupId] = append(world.store.groupGenerations[world.groupId][:1:1], gen2.signed, hostile.signed)
	world.advance(2 * time.Minute)

	if _, err := depositor.client.DropKey(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmWait) {
		t.Fatalf("a GenRotate signed by no writer: %v", err)
	}
	if len(depositor.alarms) != 1 || depositor.alarms[0].Kind != sidecar.GkmAlarmRefused || depositor.alarms[0].SidecarId != world.c.id || depositor.alarms[0].Generation != 3 {
		t.Errorf("the alarm: %+v", depositor.alarms)
	}
	if _, _, pinned, _ := depositor.client.TestPins(world.repoId); pinned != 0 {
		t.Errorf("a refused generation moved the pin to %d", pinned)
	}

	general := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	generalDepositor := general.flow(general.admit("depositor", sidecar.NewId()))
	general.stateFor()
	if _, err := generalDepositor.client.DropKey(general.ctx, general.repoId); !errors.Is(err, sidecar.ErrGkmKeyMissing) {
		t.Errorf("a repo whose kind takes no deposits: %v", err)
	}
}

// KF7's deposits: with gkm stopped the newest GenRotate the depositor holds answers while it covers its state, and
// stops answering at the first removal its state shows.
func TestADepositorSealsOnWhatItHoldsWhileGkmIsStopped(t *testing.T) {
	world, depositor := newGkmDropWorld(t)
	if _, err := depositor.client.DropKey(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	world.store.setDown(true)
	dropKey, err := depositor.client.DropKey(world.ctx, world.repoId)
	if err != nil || dropKey.Generation != 2 {
		t.Fatalf("a deposit with gkm stopped: %v", err)
	}
	world.revoke(world.x)
	world.stateFor()
	if _, err := depositor.client.DropKey(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmWait) {
		t.Errorf("a deposit past a removal with gkm stopped: %v", err)
	}
	// a depositor that holds nothing has nothing to answer with
	fresh := world.flow(world.admit("fresh", sidecar.NewId()))
	world.stateFor()
	if _, err := fresh.client.DropKey(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmUnavailable) {
		t.Errorf("a first deposit with gkm stopped: %v", err)
	}
	// nor has one whose store's holder is away, which its caller reads there and waits for
	world.store.setHolderAway(&sidecar.EvsHolderOfflineError{Holder: "Laptop"})
	if _, err := fresh.client.DropKey(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmUnavailable) {
		t.Errorf("a first deposit with the holder away: %v", err)
	} else if away, ok := sidecar.EvsHolderOfflineOf(err); !ok || away.Holder != "Laptop" {
		t.Errorf("a first deposit with the holder away does not name the holder: %v", err)
	}
}

// The renewal (plan-KEYS-drop-key-lifetime's rule 2): a writer rotates with cause SCHEDULE once the newest drop key
// has under 7 days left, and not a day earlier; a reader and a general repo's writer renew nothing.
func TestAWriterRenewsADropKeyWithUnderSevenDaysLeft(t *testing.T) {
	world, depositor := newGkmDropWorld(t)
	a := world.flows[world.a]
	lifetime := sidecar.DefaultGkmSettings().DropKeyLifetime
	// 8 days before it lapses nothing is renewed
	world.advance(lifetime - 8*24*time.Hour)
	if err := a.client.RenewDropKey(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	if world.store.newestGeneration(world.groupId) != 2 {
		t.Fatalf("a drop key with over 7 days left was renewed: generation %d", world.store.newestGeneration(world.groupId))
	}
	if err := world.flows[world.c].client.RenewDropKey(world.ctx, world.repoId); err != nil || world.store.newestGeneration(world.groupId) != 2 {
		t.Errorf("a reader renewed a drop key: %v", err)
	}
	world.advance(2 * 24 * time.Hour)
	if err := a.client.RenewDropKey(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	gen3 := world.storedGeneration(world.log.Tip(), 3).Rotate
	if sidecar.GkmCause(gen3.GetCause()) != sidecar.GkmCauseSchedule || gen3.GetDropNotAfterMs() != gen3.GetTimeMs()+lifetime.Milliseconds() {
		t.Errorf("the renewal: cause %d", gen3.GetCause())
	}
	if dropKey, err := depositor.client.DropKey(world.ctx, world.repoId); err != nil || dropKey.Generation != 3 {
		t.Errorf("the renewed drop key: %v", err)
	}

	general := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	if err := general.flows[general.a].client.RenewDropKey(general.ctx, general.repoId); err != nil || general.store.newestGeneration(general.groupId) != 1 {
		t.Errorf("a general repo's writer renewed a drop key: %v", err)
	}
}

// The renewal on gkm's pending hint (§10.6's drop keys row; QD-065): gkm hints pending to a mailbox's writers once its
// drop key has under 7 days left, and a writer on that hint rotates with cause SCHEDULE though the generation is
// younger than the ScheduleInterval past which a pending run rotates, as it is under a 20-day drop key life.
func TestAPendingHintRenewsADropKeyWithUnderSevenDaysLeft(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_MAILBOX)
	settings := sidecar.DefaultGkmSettings()
	settings.DropKeyLifetime = 20 * 24 * time.Hour
	// the hint's run commits at once, so nothing in it waits on the clock
	settings.PendingCommitDelay = 0
	settings.PendingCommitJitter = 0
	world.settings = settings
	a := world.flows[world.a]
	a.restart()
	world.advance(time.Minute)
	if _, err := a.client.RotateRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(world.ctx)
	defer cancel()
	hints, err := sidecar.NewGkmHints(ctx, &sidecar.GkmHintsArgs{Clock: world.clock})
	if err != nil {
		t.Fatal(err)
	}
	defer hints.Close()
	a.client.AttachHints(ctx, hints)
	hint, err := proto.Marshal(&protocol.GkmHint{Kind: protocol.GkmHintKind_GKM_HINT_PENDING, GroupId: world.groupId.Bytes()})
	if err != nil {
		t.Fatal(err)
	}

	// 6 days left of generation 2's drop key, the generation 14 days old
	world.advance(settings.DropKeyLifetime - settings.DropKeyRenewBefore + 24*time.Hour)
	reached := make(chan struct{})
	release := make(chan struct{})
	released := false
	defer func() {
		if !released {
			close(release)
		}
	}()
	world.store.plantHook("a", "ClaimGeneration", func() {
		close(reached)
		<-release
	})
	hints.Receive(sidecar.PushNotice{Topic: sidecar.PushTopicGkm, Version: 1, Kind: uint32(protocol.MessageType_GKM_HINT), Hint: hint})
	select {
	case <-reached:
	case <-time.After(10 * time.Second):
		// a guard: the hint's work claims nothing unless it renews
		t.Fatal("the pending hint renewed no drop key")
	}
	released = true
	close(release)
	// the hint's work holds the repo's flow until its rotation ends, so a renewal after it finds the key renewed
	if err := a.client.RenewDropKey(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	if newest := world.store.newestGeneration(world.groupId); newest != 3 {
		t.Fatalf("generation %d after the hint", newest)
	}
	gen3 := world.storedGeneration(world.log.Tip(), 3).Rotate
	if sidecar.GkmCause(gen3.GetCause()) != sidecar.GkmCauseSchedule || gen3.GetDropNotAfterMs() != gen3.GetTimeMs()+settings.DropKeyLifetime.Milliseconds() {
		t.Errorf("the renewal on the hint: cause %d", gen3.GetCause())
	}
}

// A mailbox that came with another store: count generations of that store's log, its positions far past this one's,
// signed by a sidecar this log never knew, and nothing of this log yet. The state holds the store's merge entry.
func newGkmCarriedDropWorld(t *testing.T, count int) (*gkmFlowWorld, *gkmWorld, []*gkmWorldGeneration) {
	t.Helper()
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_MAILBOX)
	source := newGkmWorld(t, protocol.RepoKind_REPO_KIND_MAILBOX)
	source.log = sidecartest.NewFakeGkmAuthLogOf("a merged store's log")
	source.repoId, source.repo.RepoId = world.repoId, world.repoId.Bytes()
	writer := source.admit("a writer of the merged store")
	source.grant(true, writer)
	view := source.state()
	for range 300 {
		view = source.state()
	}
	carried := []*gkmWorldGeneration{}
	var parent *gkmWorldGeneration
	for range count {
		parent = source.generation(view, writer, parent, sidecar.GkmCauseRequest, nil)
		carried = append(carried, parent)
	}
	world.merges = []sidecar.ConfigHostedMerge{{
		SourceGenesisSha256: [32]byte(source.log.GenesisSha256()), SidecarId: world.a.id, MigrationId: sidecar.NewId(), At: 1,
	}}
	world.stateFor()
	world.serve(carried...)
	return world, source, carried
}

// Has gkm serve these as the group's ladder.
func (self *gkmFlowWorld) serve(generations ...*gkmWorldGeneration) {
	signed := []*bridge.Signed{}
	for _, generation := range generations {
		signed = append(signed, generation.signed)
	}
	self.store.groupGenerations[self.groupId] = signed
}

// The next generation of this world's log over parent, which may be another log's.
func (self *gkmFlowWorld) dropGeneration(rotator *gkmWorldDevice, parent *gkmWorldGeneration, cause sidecar.GkmCause) *gkmWorldGeneration {
	self.t.Helper()
	view := self.log.Tip()
	key, rotate, err := parent.key.NextGenerationIn(self.groupId, &sidecar.GkmGenerationArgs{
		Cause: cause, Auth: view.Pin(), Time: self.now, HoldersSha256: self.holdersSha256(view, self.now), DropNotAfter: self.now.Add(24 * time.Hour),
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return self.signGeneration(view, rotator, key, rotate)
}

// A depositor of this log that holds nothing of the repo.
func (self *gkmFlowWorld) newDepositor(label string) *gkmFlowDevice {
	self.t.Helper()
	depositor := self.flow(self.admit(label, sidecar.NewId()))
	self.stateFor()
	return depositor
}

// A repo of a merged store: a new depositor begins at the first generation under its own log's pin, though the ladder
// before it is another log's, at a higher position there, longer than one answer and signed by a sidecar this log never
// knew. Until that generation it seals to none, and after it a signer this log doesn't know is refused.
func TestADepositorOfAMergedRepoBeginsAtItsOwnLogsFirstGeneration(t *testing.T) {
	world, source, carried := newGkmCarriedDropWorld(t, 65)
	depositor := world.newDepositor("depositor")
	for range 2 {
		if _, err := depositor.client.DropKey(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmWait) {
			t.Fatalf("a ladder of another log alone: %v", err)
		}
	}
	if _, _, pinned, _ := depositor.client.TestPins(world.repoId); pinned != 0 || len(depositor.alarms) != 0 || len(depositor.forks) != 0 {
		t.Fatalf("a carried generation left a pin at %d or an alarm: %+v", pinned, depositor.alarms)
	}
	own := world.dropGeneration(world.a, carried[64], sidecar.GkmCauseRequest)
	world.serve(append(carried[:65:65], own)...)
	dropKey, err := depositor.client.DropKey(world.ctx, world.repoId)
	if err != nil || dropKey.Generation != 66 || !bytes.Equal(dropKey.PublicKey, own.rotate.GetDropPublicKey()) {
		t.Fatalf("the first generation of its own log: %+v %v", dropKey, err)
	}
	next := world.dropGeneration(world.a, own, sidecar.GkmCauseRequest)
	world.serve(append(carried[:65:65], own, next)...)
	for _, device := range []*gkmFlowDevice{depositor, world.newDepositor("a later depositor")} {
		if dropKey, err := device.client.DropKey(world.ctx, world.repoId); err != nil || dropKey.Generation != 67 {
			t.Errorf("%s, the generation after it: %+v %v", device.label, dropKey, err)
		}
	}

	// another log's generation after this log's own
	source.groupId = world.groupId
	foreign := source.generation(source.log.Tip(), source.devices[0], next, sidecar.GkmCauseRequest, nil)
	world.serve(append(carried[:65:65], own, next, foreign)...)
	for _, device := range []*gkmFlowDevice{depositor, world.newDepositor("the last depositor")} {
		if _, err := device.client.DropKey(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmAuthentication) {
			t.Errorf("%s, a signer its log never knew: %v", device.label, err)
		}
	}
}

// Without a merge entry in its log a depositor takes no generation it can't verify.
func TestADepositorPassesACarriedLadderOnlyUnderAMergeEntry(t *testing.T) {
	world, _, carried := newGkmCarriedDropWorld(t, 2)
	world.merges = nil
	depositor := world.newDepositor("depositor")
	world.serve(append(carried, world.dropGeneration(world.a, carried[1], sidecar.GkmCauseRequest))...)
	if _, err := depositor.client.DropKey(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmAuthentication) {
		t.Errorf("a ladder of a log nobody gave over: %v", err)
	}
}

// A sidecar of both logs signs in either. What it signed under the other log's pin is that log's, whose holders this log
// never judged.
func TestADepositorSealsToNoCarriedGenerationOfASignerItKnows(t *testing.T) {
	world, source, carried := newGkmCarriedDropWorld(t, 1)
	both := source.admitAlso(world.a)
	source.grant(true, both)
	known := source.generation(source.state(), both, carried[0], sidecar.GkmCauseRequest, func(args *sidecar.GkmGenerationArgs) {
		args.DropNotAfter = args.Time.Add(24 * time.Hour)
	})
	world.serve(carried[0], known)
	depositor := world.newDepositor("depositor")
	if _, err := depositor.client.DropKey(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmWait) {
		t.Errorf("a carried generation under a known key: %v", err)
	}
	if len(depositor.alarms) != 0 {
		t.Errorf("it alarmed: %+v", depositor.alarms[0])
	}
}

// What a depositor can't tell of the first rotation over a carried ladder makes it wait, and poisons nothing: a drop of
// this log that may be later than the form, and a scheduled rotation there. A REMOVE is right in either case.
func TestADepositorWaitsWhereACarriedLaddersFirstCauseIsUntold(t *testing.T) {
	for _, c := range []struct {
		name   string
		shrunk bool
		cause  sidecar.GkmCause
		want   error
	}{
		{name: "a drop and a REQUEST", shrunk: true, cause: sidecar.GkmCauseRequest, want: sidecar.ErrGkmWait},
		{name: "a drop and a REMOVE", shrunk: true, cause: sidecar.GkmCauseRemove},
		{name: "a scheduled rotation", cause: sidecar.GkmCauseSchedule, want: sidecar.ErrGkmWait},
	} {
		t.Log(c.name)
		world, _, carried := newGkmCarriedDropWorld(t, 1)
		depositor := world.newDepositor("depositor")
		if c.shrunk {
			world.revoke(world.x)
			world.stateFor()
		}
		world.serve(carried[0], world.dropGeneration(world.a, carried[0], c.cause))
		if _, err := depositor.client.DropKey(world.ctx, world.repoId); !errors.Is(err, c.want) {
			t.Errorf("the first rotation: %v", err)
		}
		if len(depositor.alarms) != 0 {
			t.Errorf("it alarmed: %+v", depositor.alarms[0])
		}
	}
}

// More rotations than one answer holds: a new depositor and one that was away reach the newest, each along the whole
// ladder from where it begins.
func TestADepositorReadsPastOneAnswer(t *testing.T) {
	world, away := newGkmDropWorld(t)
	if _, err := away.client.DropKey(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	generations := []*gkmWorldGeneration{world.gen1}
	served := world.store.groupGenerations[world.groupId][:2:2]
	second := world.storedGeneration(world.log.Tip(), 2)
	key, err := world.flows[world.a].client.RepoKey(world.ctx, world.repoId, 2)
	if err != nil {
		t.Fatal(err)
	}
	generations = append(generations, &gkmWorldGeneration{key: key, generation: second, rotate: second.Rotate, signed: served[1]})
	for range 2 + 65 {
		generations = append(generations, world.dropGeneration(world.a, generations[len(generations)-1], sidecar.GkmCauseRequest))
	}
	world.serve(generations...)
	for _, device := range []*gkmFlowDevice{away, world.newDepositor("a new depositor")} {
		if dropKey, err := device.client.DropKey(world.ctx, world.repoId); err != nil || dropKey.Generation != uint64(len(generations)) {
			t.Errorf("%s: %+v %v", device.label, dropKey, err)
		}
		if len(device.alarms) != 0 {
			t.Errorf("%s alarmed: %+v", device.label, device.alarms[0])
		}
	}
}

// A route that leaves a generation out, changes their order or serves another in one's place is refused, in the carried
// part and in this log's own, and moves no pin.
func TestADepositorRefusesALadderTheRouteChanged(t *testing.T) {
	for _, carriedPart := range []bool{true, false} {
		for name, change := range map[string]func(world *gkmFlowWorld, source *gkmWorld, ladder []*gkmWorldGeneration, at int) []*gkmWorldGeneration{
			"left out": func(_ *gkmFlowWorld, _ *gkmWorld, ladder []*gkmWorldGeneration, at int) []*gkmWorldGeneration {
				return slices.Delete(ladder, at, at+1)
			},
			"its beginning left out": func(_ *gkmFlowWorld, _ *gkmWorld, ladder []*gkmWorldGeneration, at int) []*gkmWorldGeneration {
				return ladder[at:]
			},
			"reordered": func(_ *gkmFlowWorld, _ *gkmWorld, ladder []*gkmWorldGeneration, at int) []*gkmWorldGeneration {
				ladder[at], ladder[at-1] = ladder[at-1], ladder[at]
				return ladder
			},
			"replaced": func(world *gkmFlowWorld, source *gkmWorld, ladder []*gkmWorldGeneration, at int) []*gkmWorldGeneration {
				if at < 3 {
					ladder[at] = source.generation(source.log.Tip(), source.devices[0], ladder[at-1], sidecar.GkmCauseRequest, nil)
				} else {
					ladder[at] = world.dropGeneration(world.a, ladder[at-1], sidecar.GkmCauseRequest)
				}
				return ladder
			},
		} {
			at := 4
			if carriedPart {
				at = 1
			}
			t.Log(fmt.Sprintf("%s, carried %t", name, carriedPart))
			world, source, ladder := newGkmCarriedDropWorld(t, 3)
			depositor := world.newDepositor("depositor")
			for range 3 {
				ladder = append(ladder, world.dropGeneration(world.a, ladder[len(ladder)-1], sidecar.GkmCauseRequest))
			}
			world.serve(change(world, source, ladder, at)...)
			if _, err := depositor.client.DropKey(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmReplyInvalid) && !errors.Is(err, sidecar.ErrGkmAuthOffChain) {
				t.Errorf("a changed ladder: %v", err)
			}
			if _, _, pinned, _ := depositor.client.TestPins(world.repoId); pinned != 0 {
				t.Errorf("it moved the pin to %d", pinned)
			}
		}
	}
}
