package gkmschedule

// FS-24 on T2 and T3 (KEYS-M2-27; §10.6's pending changes and late wraps rows, D-KEYS-19, DESIGN-DETAILS 6.2.3's H1 and H3):
// an idle writer is told its work on its per-client gkm topic, at a generation nothing has moved, after a Redis loss
// too, and does it within the gate's target; a rotation raises gkm:<group_id> for the repo's readers at its generation;
// a holder's late ask raises wrap-pending, which a writer answers with a late delivery to the holder's current key; and
// 6.6's H1 repeats pending while a dropped holder opens the newest generation, and stops at the REMOVE rotation past
// it. gkm's reconciler runs on the world's log and clock; hints are waited on as they land, never slept for.

import (
	"bytes"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/gkmservice"
	"github.com/urnetwork/sidecar/protocol"
)

// A world past KF1 with the reconciler running: a, its creator and admin, and b, member devices, and the agent d, each a
// writer that holds generation 1.
func newFsKeysHintWorld(t FsKeysT, newWorld FsKeysNewWorld) (*FsKeysWorld, *gkmservice.GkmReconciler, *FsKeysDevice, *FsKeysDevice, *FsKeysDevice) {
	world := newWorld(protocol.RepoKind_REPO_KIND_GENERAL)
	a := world.AddMember("a", false)
	b := world.AddMember("b", false)
	d := world.AddAgent("d")
	world.Grant(true, a, b, d)
	world.Admin(a)
	reconciler := world.StartReconciler(nil)
	world.AwaitPass(reconciler, func() { world.Advance() })
	world.Publish()
	world.Create(a)
	for _, device := range []*FsKeysDevice{b, d} {
		world.convergesOn(device, 1)
	}
	return world, reconciler, a, b, d
}

// A pending hint about the world's group on the device's per-client gkm topic.
func (self *FsKeysWorld) pendingHint(hint *FsKeysHint) bool {
	return hint.Topic == sidecar.PushTopicGkm && hint.Hint.GetKind() == protocol.GkmHintKind_GKM_HINT_PENDING &&
		bytes.Equal(hint.Hint.GetGroupId(), self.GroupId.Bytes())
}

// FS-24: a member device e joins the repo's readers with no generation since: the reconciler tells the idle
// writers pending, on their per-client topic, naming the group, the generation unchanged, and e's read, finding no
// delivery, asks for one late, which tells them wrap-pending naming e; the hinted writer's work,
// the pending check and the sync that answers late asks, delivers to e LATE at once, by the clock the hint went at;
// after Redis is lost the next holder change is hinted the same way, its version above every earlier one, and done
// the same way. Nothing rotates.
func FsKeysScheduleIdleWriterHint(t FsKeysT, newWorld FsKeysNewWorld) {
	world, reconciler, a, b, _ := newFsKeysHintWorld(t, newWorld)

	join := func(label string, after *FsKeysHint) *FsKeysHint {
		t.Helper()
		reader := world.AddMember(label, false)
		world.Grant(false, reader)
		world.AwaitPass(reconciler, func() { world.Advance() })
		world.Publish()
		hinted := func(hint *FsKeysHint) bool {
			return world.pendingHint(hint) && (after == nil || after.Version < hint.Version)
		}
		hint := world.AwaitHint(a, hinted)
		world.AwaitHint(b, hinted)
		if count := world.GenerationCount(); count != 1 {
			t.Fatalf("%s: a generation moved before the writers acted: %d", label, count)
		}
		hintedAt := world.Clock.Now()
		// the new reader, holding no delivery, asks for one late: the writers are told wrap-pending naming it
		if _, err := reader.Client.CurrentRepoKey(world.Ctx, world.RepoId); err == nil {
			t.Fatalf("%s: the new reader reads with no delivery", label)
		}
		asked := func(hint *FsKeysHint) bool {
			return hint.Topic == sidecar.PushTopicGkm && hint.Hint.GetKind() == protocol.GkmHintKind_GKM_HINT_WRAP_PENDING &&
				bytes.Equal(hint.Hint.GetGroupId(), world.GroupId.Bytes()) &&
				string(hint.Hint.GetRecipient()) == fsKeysRecipient(reader.SidecarId())
		}
		world.AwaitHint(a, asked)
		world.AwaitHint(b, asked)
		pending, _, err := a.Client.KeyDeliveryPending(world.Ctx, world.RepoId)
		if err != nil || !pending {
			t.Fatalf("%s: the hinted writer finds nothing pending: %v", label, err)
		}
		world.Again(label+": the hinted writer's sync", func() error { return a.Client.SyncRepo(world.Ctx, world.RepoId) })
		world.Again(label+": the hinted writer's pending run", func() error { return a.Client.RunPending(world.Ctx, world.RepoId) })
		if !world.WrapRecipients(1)[reader.SidecarId()] {
			t.Fatalf("%s: the hinted work delivered nothing to the new reader", label)
		}
		world.convergesOn(reader, 1)
		// the work took no time past the hint: well within the gate's target
		if elapsed := world.Clock.Now().Sub(hintedAt); 0 < elapsed {
			t.Errorf("%s: the hinted work took %s", label, elapsed)
		}
		if count := world.GenerationCount(); count != 1 {
			t.Errorf("%s: the hinted work rotated: %d generations", label, count)
		}
		return hint
	}
	hinted := join("e", nil)

	// Redis is lost: soft state only, so the next change is hinted all the same, its version from gkm's clock, which
	// has moved on, above the last
	world.LoseRedis()
	world.Clock.Advance(time.Second)
	again := join("f", hinted)
	if again.Version <= hinted.Version {
		t.Errorf("a hint after the loss at version %d, not above %d", again.Version, hinted.Version)
	}
}

// FS-24 and D-KEYS-19: the agent's rotation raises gkm:<group_id> to the repo's readers at the new generation, the
// topic's version, so an idle reader learns of it.
func FsKeysScheduleRotationGroupHint(t FsKeysT, newWorld FsKeysNewWorld) {
	world, _, a, b, d := newFsKeysHintWorld(t, newWorld)
	key, err := d.Client.RotateRepo(world.Ctx, world.RepoId)
	if err != nil || key.Generation() != 2 {
		t.Fatalf("the agent's rotation: %v", err)
	}
	topic := sidecar.PushTopicGkmGroup(world.GroupId)
	for _, device := range []*FsKeysDevice{a, b} {
		world.AwaitHint(device, func(hint *FsKeysHint) bool { return hint.Topic == topic && hint.Version == 2 })
		world.convergesOn(device, 2)
	}
}

// FS-24 and §10.6's late wraps row: the agent replaces its ReaderKey and asks for the newest generation under the new
// key's k8: gkm tells the writers wrap-pending naming it, a writer delivers late at the new key, and the agent opens
// the generation with that key.
func FsKeysScheduleLateAsk(t FsKeysT, newWorld FsKeysNewWorld) {
	world, _, a, _, d := newFsKeysHintWorld(t, newWorld)
	if _, err := a.Client.RotateRepo(world.Ctx, world.RepoId); err != nil {
		t.Fatal(err)
	}
	staged := world.WrapRecipients(2)
	if !staged[d.SidecarId()] {
		t.Fatal("generation 2 holds no staged ReaderWrap to the agent")
	}
	// a new key past gkm's one replacement a day, and the ask under its k8
	world.Clock.Advance(25 * time.Hour)
	d.PublishReaderKey()
	if _, err := d.Api.Wraps(world.Ctx, world.RepoId, world.GroupId, 2, &sidecar.GkmWrapsQuery{
		Recipient: fsKeysRecipient(d.SidecarId()), Want: d.readerKeySha256[:8], Since: world.Clock.Now(),
	}); err != nil {
		t.Fatalf("the late ask: %v", err)
	}
	hint := world.AwaitHint(a, func(hint *FsKeysHint) bool {
		return hint.Hint.GetKind() == protocol.GkmHintKind_GKM_HINT_WRAP_PENDING && string(hint.Hint.GetRecipient()) == fsKeysRecipient(d.SidecarId())
	})
	if err := a.Client.DeliverLate(world.Ctx, world.RepoId, string(hint.Hint.GetRecipient())); err != nil {
		t.Fatalf("the late delivery: %v", err)
	}
	// the agent forgets its old key's private half: only the late delivery to its new key opens generation 2
	for keySha256 := range d.readerPrivateKeys {
		if !bytes.Equal([]byte(keySha256), d.readerKeySha256) {
			delete(d.readerPrivateKeys, keySha256)
		}
	}
	d.Restart()
	if err := d.Client.SyncRepo(world.Ctx, world.RepoId); err != nil {
		t.Fatalf("the agent's sync: %v", err)
	}
	held, err := d.Client.CurrentRepoKey(world.Ctx, world.RepoId)
	if err != nil || held.Generation() != 2 {
		t.Fatalf("the agent's generation 2 by its new key: %v", err)
	}
}

// One whole pass of the reconciler's sweeps, page by page from the start.
func (self *FsKeysWorld) Sweep(reconciler *gkmservice.GkmReconciler) {
	self.t.Helper()
	cursor := &gkmservice.GkmSweepCursor{}
	for pageCount := 0; ; pageCount += 1 {
		next, done, err := reconciler.SweepPage(self.Ctx, cursor)
		if err != nil {
			self.t.Fatalf("a sweep page: %v", err)
		}
		if done {
			return
		}
		if 1000 < pageCount {
			self.t.Fatal("the sweep never ended")
		}
		cursor = next
	}
}

// How many hints device was told that match takes.
func (self *FsKeysWorld) HintCount(device *FsKeysDevice, match func(hint *FsKeysHint) bool) int {
	count := 0
	for _, hint := range self.Hints(device) {
		if match(hint) {
			count += 1
		}
	}
	return count
}

// The reconciler's next pass after the world's clock moves past its gate interval, its timer's own wake.
func (self *FsKeysWorld) AwaitTimedPass(reconciler *gkmservice.GkmReconciler) {
	self.t.Helper()
	interval := gkmservice.DefaultGkmReconcilerSettings().PendingHintInterval
	self.AwaitPass(reconciler, func() { self.Clock.Advance(interval + time.Second) })
}

// FS-24, 6.6's H1: x is revoked and the reconciler hints pending; while the newest generation is one x opens, the gate
// closed, pending repeats at each PendingHintInterval; the agent's REMOVE rotation, the first generation past the drop,
// reopens the gate and stops it.
func FsKeysScheduleDroppedHolderHint(t FsKeysT, newWorld FsKeysNewWorld) {
	world := newWorld(protocol.RepoKind_REPO_KIND_GENERAL)
	a := world.AddMember("a", false)
	b := world.AddMember("b", false)
	x := world.AddMember("x", false)
	d := world.AddAgent("d")
	world.Grant(true, a, b, x, d)
	world.Admin(a)
	reconciler := world.StartReconciler(nil)
	world.AwaitPass(reconciler, func() { world.Advance() })
	world.Publish()
	world.Create(a)
	for _, device := range []*FsKeysDevice{b, x, d} {
		world.convergesOn(device, 1)
	}
	world.Revoke(x)
	x.Offline = true
	world.AwaitPass(reconciler, func() { world.Advance() })
	hinted := world.AwaitHint(a, world.pendingHint)
	generation1 := world.Generation(1)
	if sidecar.GkmGatePasses(world.Log.Tip(), world.RepoId, generation1.Rotate.GetAuth(), world.GenerationTime(generation1), world.Clock.Now()) {
		t.Fatalf("the gate passes a generation the revoked device opens")
	}
	// the gate closed, and nobody rotating: pending repeats, to every writer, each time a newer hint
	for range 2 {
		world.AwaitTimedPass(reconciler)
		again := world.AwaitHint(a, func(hint *FsKeysHint) bool { return world.pendingHint(hint) && hinted.Version < hint.Version })
		world.AwaitHint(b, func(hint *FsKeysHint) bool { return world.pendingHint(hint) && hinted.Version < hint.Version })
		hinted = again
	}
	if key, err := d.Client.EnsureWritable(world.Ctx, world.RepoId); err != nil || key.Generation() != 2 || key.Cause() != sidecar.GkmCauseRemove {
		t.Fatalf("the agent's REMOVE rotation: %v", err)
	}
	generation2 := world.Generation(2)
	if !sidecar.GkmGatePasses(world.Log.Tip(), world.RepoId, generation2.Rotate.GetAuth(), world.GenerationTime(generation2), world.Clock.Now()) {
		t.Fatalf("the REMOVE rotation does not reopen the gate")
	}
	// the pass that finds the gate open forgets it: pending stops
	after := world.HintCount(a, world.pendingHint)
	world.AwaitTimedPass(reconciler)
	world.AwaitTimedPass(reconciler)
	if stopped := world.HintCount(a, world.pendingHint); stopped != after {
		t.Errorf("pending went on past the REMOVE rotation: %d hints, %d after it", stopped, after)
	}
	for _, device := range []*FsKeysDevice{a, b} {
		world.convergesOn(device, 2)
	}
	if reached := world.RemovedReach(x); reached != 1 {
		t.Errorf("the revoked device reaches generation %d", reached)
	}
}
