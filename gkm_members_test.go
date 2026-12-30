//go:build !sidecar_http

// The pending work of a repo's keys on the fake gkm (KEYS-M2-21, §22.5's KF2 to KF4, DESIGN-DETAILS 6.6): one rotation
// for every reader that left, delivered to those that read now; a rotation that fails its checks poisoned, never sealed
// to and rotated past; an agent's rotation taken with no second one; one pinned above the state, which waits; one whose
// pin a device retains no more, taken and held against no one; the admission's signer, which delivers the first wrap
// with no writer online; and gkm's pending hint, which another holder answers after PendingCommitDelay.

package sidecar_test

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A flow world with every reader holding generation 1.
func newGkmEngineWorld(t *testing.T, kind protocol.RepoKind) *gkmFlowWorld {
	world := newGkmFlowWorld(t, kind)
	world.holdAll()
	return world
}

// A flow world with an agent that writes and holds generation 1, and x revoked: a REMOVE rotation is due, which any
// writer makes.
func newGkmRevokedWorld(t *testing.T) (*gkmFlowWorld, *gkmFlowDevice) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	agent := world.admit("agent", sidecar.NewId())
	world.grant(true, agent)
	world.stateFor()
	flow := world.hold(agent, world.gen1)
	world.revoke(world.x)
	world.stateFor()
	return world, flow
}

// Admits a member device that reads the repo, its ReaderKey at gkm and no generation held.
func (self *gkmFlowWorld) admitReader(label string) *gkmWorldDevice {
	self.t.Helper()
	device := self.admit(label)
	self.grant(false, device)
	self.flow(device)
	return device
}

// Fails unless each device holds the key of the generation gkm serves at view, unpoisoned, and has alarmed nothing.
func (self *gkmFlowWorld) requireHeld(view sidecar.GkmAuthView, generation uint64, devices ...*gkmWorldDevice) {
	self.t.Helper()
	commitment := self.storedGeneration(view, generation).Rotate.GetCommitment()
	for _, device := range devices {
		flow := self.flows[device]
		held, poisoned, found, err := flow.client.TestHeldGeneration(self.repoId, generation)
		if err != nil || !found || held == nil || poisoned || !bytes.Equal(held.Commitment(), commitment) {
			self.t.Errorf("%s's generation %d: found %t, poisoned %t, %v", device.label, generation, found, poisoned, err)
		}
		if _, pinned, err := flow.client.TestPins(self.repoId); err != nil || pinned != generation {
			self.t.Errorf("%s's generation pin: %d %v", device.label, pinned, err)
		}
		if len(flow.alarms) != 0 {
			self.t.Errorf("%s alarmed: %+v", device.label, flow.alarms[0])
		}
	}
}

// One rotation for all that is pending (KF2, KF4): a writer at a state past two revocations and an admission rotates
// once, with cause REMOVE, and stages a ReaderWrap to every other device that reads the repo now, the new one among
// them, and none to one that left. Each takes it, the devices that left open nothing of it, and nothing is due after.
func TestOneRotationCoversEveryPendingRemove(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.revoke(world.x)
	world.revoke(world.c)
	d := world.admitReader("d")
	second := world.stateFor()

	if err := world.flows[world.a].client.RunPending(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	if world.store.newestGeneration(world.groupId) != 2 || world.store.callCount("ClaimGeneration") != 1 {
		t.Fatalf("one rotation for two revocations and an admission: gkm at generation %d after %d claims", world.store.newestGeneration(world.groupId), world.store.callCount("ClaimGeneration"))
	}
	gen2 := world.storedGeneration(second, 2)
	if sidecar.GkmCause(gen2.Rotate.GetCause()) != sidecar.GkmCauseRemove || gen2.Rotate.GetWrapCount() != 3 {
		t.Errorf("the rotation: cause %d, wrap_count %d", gen2.Rotate.GetCause(), gen2.Rotate.GetWrapCount())
	}
	want := map[string]sidecar.GkmDeliveryKind{"s:b": sidecar.GkmDeliveryStaged, "s:p": sidecar.GkmDeliveryStaged, "s:d": sidecar.GkmDeliveryStaged}
	if recipients := world.deliveryRecipients(2); !maps.Equal(recipients, want) {
		t.Errorf("deliveries of generation 2: %v", recipients)
	}
	if verdict := world.memberAccepts(second, 2); !verdict.Passed() {
		t.Errorf("a member's check of the rotation: %+v", verdict)
	}
	for _, device := range []*gkmWorldDevice{world.a, world.b, world.p, d} {
		if err := world.flows[device].client.RunPending(world.ctx, world.repoId); err != nil {
			t.Errorf("%s's run after the rotation: %v", device.label, err)
		}
	}
	world.requireHeld(second, 2, world.a, world.b, world.p, d)
	if world.store.newestGeneration(world.groupId) != 2 || world.store.callCount("ClaimGeneration") != 1 {
		t.Errorf("a second rotation with nothing due: generation %d", world.store.newestGeneration(world.groupId))
	}
	for _, device := range []*gkmWorldDevice{world.x, world.c} {
		if _, err := world.flows[device].client.RepoKey(world.ctx, world.repoId, 2); !errors.Is(err, sidecar.ErrGkmKeyMissing) {
			t.Errorf("%s, which left, asks for generation 2: %v", device.label, err)
		}
	}
}

// R3's member half: a rotation that names no REMOVE over a revocation its own state shows, which gkm took, is refused
// by every device that reads it: each alarms refused once, naming its signer and the generation, and holds it as
// poisoned. Nobody seals to it: a device that may not rotate waits, and a writer's next run rotates past it with cause
// REMOVE, which they all take.
func TestARefusedRotationIsPoisonedAndRotatedPast(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.revoke(world.x)
	second := world.stateFor()
	// b's twin: a REQUEST over x's revocation, delivered to every device that still reads
	refused := world.generation(second, world.b, world.gen1, sidecar.GkmCauseRequest, nil)
	world.store.groupGenerations[world.groupId] = append(world.store.groupGenerations[world.groupId], refused.signed)
	for _, device := range []*gkmWorldDevice{world.a, world.c, world.p} {
		checked, err := sidecar.GkmAdmittedReaderKey(second, world.store.readerKeys[device.id], device.id, world.now.UnixMilli())
		if err != nil {
			t.Fatal(err)
		}
		world.putDelivery(world.deliveryTo(second, world.b, refused, sidecar.GkmWrapTypeReader, device.id.Bytes(), checked.Body.GetXwingPublicKey(), sidecar.GkmDeliveryStaged, nil, time.Time{}))
	}

	for _, device := range []*gkmWorldDevice{world.c, world.p} {
		flow := world.flows[device]
		if err := flow.client.RunPending(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmNotWriter) {
			t.Errorf("%s, which may not rotate, at a refused rotation: %v", device.label, err)
		}
		// what it reads with stays the generation before, and what others sealed to the refused one is read by its number
		if key, err := flow.client.CurrentRepoKey(world.ctx, world.repoId); err != nil || key.Generation() != 1 {
			t.Errorf("%s's current key after a refused rotation: %+v %v", device.label, key, err)
		} else if second.Repo(world.repoId).GetHoldersShrunkAt() <= key.Auth().GetVersion() {
			// what a group's removal and an enclave's seat judge by
			t.Errorf("%s's current key covers the removal, which has no generation yet", device.label)
		}
		if key, err := flow.client.RepoKey(world.ctx, world.repoId, 2); err != nil || key.Generation() != 2 {
			t.Errorf("%s's key of the refused generation, by its number: %v", device.label, err)
		}
	}
	if world.store.callCount("ClaimGeneration") != 0 {
		t.Fatalf("a device that may not rotate claimed")
	}
	a := world.flows[world.a]
	key, err := a.client.EnsureWritable(world.ctx, world.repoId)
	if err != nil {
		t.Fatal(err)
	}
	gen3 := world.storedGeneration(second, 3)
	if key.Generation() != 3 || sidecar.GkmCause(gen3.Rotate.GetCause()) != sidecar.GkmCauseRemove || !bytes.Equal(gen3.Rotate.GetParentCommitment(), refused.rotate.GetCommitment()) {
		t.Errorf("the writer's key past the refused rotation: generation %d, cause %d", key.Generation(), gen3.Rotate.GetCause())
	}
	for _, device := range []*gkmWorldDevice{world.a, world.c, world.p} {
		flow := world.flows[device]
		if len(flow.alarms) != 1 || flow.alarms[0].Kind != sidecar.GkmAlarmRefused || flow.alarms[0].SidecarId != world.b.id || flow.alarms[0].Generation != 2 ||
			flow.alarms[0].Reason != sidecar.GkmRefusalCause {
			t.Errorf("%s's alarms: %+v", device.label, flow.alarms)
		}
		if _, poisoned, found, err := flow.client.TestHeldGeneration(world.repoId, 2); err != nil || !found || !poisoned {
			t.Errorf("%s does not hold the refused generation as poisoned: %v", device.label, err)
		}
		if err := flow.client.RunPending(world.ctx, world.repoId); err != nil {
			t.Errorf("%s at the rotation past it: %v", device.label, err)
		}
		if held, poisoned, found, err := flow.client.TestHeldGeneration(world.repoId, 3); err != nil || !found || held == nil || poisoned {
			t.Errorf("%s's generation 3: found %t, poisoned %t, %v", device.label, found, poisoned, err)
		}
		if key, err := flow.client.CurrentRepoKey(world.ctx, world.repoId); err != nil || key.Generation() != 3 {
			t.Errorf("%s's current key past the refused rotation: %+v %v", device.label, key, err)
		}
	}
	if world.store.newestGeneration(world.groupId) != 3 {
		t.Errorf("gkm at generation %d", world.store.newestGeneration(world.groupId))
	}
}

// KF4 from an agent that writes (owner decision 114): its run rotates for the revocation, with a delivery to every
// device that reads and none to the one that left; a member device's run after it takes that generation and makes no
// second one.
func TestAnAgentsRotationIsTakenWithNoSecondOne(t *testing.T) {
	world, agent := newGkmRevokedWorld(t)
	third := world.log.Tip()
	if err := agent.client.RunPending(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	gen2 := world.storedGeneration(third, 2)
	if sidecar.GkmCause(gen2.Rotate.GetCause()) != sidecar.GkmCauseRemove || gen2.SignerId != agent.id {
		t.Errorf("the agent's rotation: cause %d", gen2.Rotate.GetCause())
	}
	want := map[string]sidecar.GkmDeliveryKind{"s:a": sidecar.GkmDeliveryStaged, "s:b": sidecar.GkmDeliveryStaged, "s:c": sidecar.GkmDeliveryStaged, "s:p": sidecar.GkmDeliveryStaged}
	if recipients := world.deliveryRecipients(2); !maps.Equal(recipients, want) {
		t.Errorf("deliveries of generation 2: %v", recipients)
	}
	for _, device := range []*gkmWorldDevice{world.a, world.b, world.c, world.p} {
		if err := world.flows[device].client.RunPending(world.ctx, world.repoId); err != nil {
			t.Errorf("%s's run after the agent's: %v", device.label, err)
		}
	}
	world.requireHeld(third, 2, world.a, world.b, world.c, world.p)
	if world.store.newestGeneration(world.groupId) != 2 || world.store.callCount("ClaimGeneration") != 1 {
		t.Errorf("a second rotation for one revocation: generation %d after %d claims", world.store.newestGeneration(world.groupId), world.store.callCount("ClaimGeneration"))
	}
}

// A rotation at a pin above a device's state: the device can't judge it (R2), so it holds nothing of it, alarms
// nothing, and its run waits on ErrGkmAuthAhead without a rotation of its own; once its state reaches that pin, it
// takes it.
func TestARotationPinnedAboveTheStateWaitsForIt(t *testing.T) {
	world, agent := newGkmRevokedWorld(t)
	a := world.flows[world.a]
	// the agent's log moves on past a's, and its rotation is pinned there
	fourth := world.stateFor(world.a)
	if err := agent.client.RunPending(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	if err := a.client.RunPending(world.ctx, world.repoId); !errors.Is(err, sidecar.ErrGkmAuthAhead) {
		t.Fatalf("a run at a rotation above its state: %v", err)
	}
	if world.store.newestGeneration(world.groupId) != 2 || world.store.callCount("ClaimGeneration") != 1 {
		t.Fatalf("gkm at generation %d after %d claims", world.store.newestGeneration(world.groupId), world.store.callCount("ClaimGeneration"))
	}
	if len(a.alarms) != 0 {
		t.Errorf("a generation a cannot judge alarmed: %+v", a.alarms[0])
	}
	if _, _, found, err := a.client.TestHeldGeneration(world.repoId, 2); err != nil || found {
		t.Errorf("a holds generation 2 above its state: %v", err)
	}
	a.client.AuthAdvanced(fourth)
	if err := a.client.RunPending(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	world.requireHeld(fourth, 2, world.a)
	if world.store.callCount("ClaimGeneration") != 1 {
		t.Errorf("a rotated past a generation that covers")
	}
}

// A rotation whose pin a device retains no more is not judged and counts against no one: a device that was away takes
// it with its key, against gen/<g>'s commitment, and alarms nothing.
func TestARotationWhosePinIsRetainedNoMoreIsTaken(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.stateFor(world.b)
	key, err := world.flows[world.a].client.RotateRepo(world.ctx, world.repoId)
	if err != nil || key.Generation() != 2 {
		t.Fatalf("a's rotation: %v", err)
	}
	// b returns two positions later, retaining only the newest
	world.stateFor(world.b)
	fourth := world.stateFor()
	world.log.Retain(fourth.Pin().GetVersion())
	if err := world.flows[world.b].client.RunPending(world.ctx, world.repoId); err != nil {
		t.Fatalf("a rotation at a pin that is retained no more: %v", err)
	}
	world.requireHeld(fourth, 2, world.b)
}

// The config's first wraps (owner decisions 128, 182): the signer of an admission, a device that writes no config,
// delivers the new device's first wrap with no admin online and waits for nothing; a device that neither writes the
// config nor signed the admission delivers nothing, nor does a read_only one; and a writer would after
// PendingCommitDelay.
func TestAnAdmissionsSignerDeliversTheFirstWrapWithNoAdminOnline(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_CONFIG)
	d := world.admitReader("d")
	d.row.AdmissionSigners = [][]byte{world.c.id.Bytes()}
	second := world.stateFor()
	for _, device := range []*gkmWorldDevice{world.x, world.p} {
		client := world.flows[device].client
		if err := errors.Join(client.SyncRepo(world.ctx, world.repoId), client.RunPending(world.ctx, world.repoId)); err != nil {
			t.Fatalf("%s's sync and run: %v", device.label, err)
		}
		if pending, granting, err := client.KeyDeliveryPending(world.ctx, world.repoId); err != nil || pending || granting {
			t.Errorf("%s: pending %t, granting %t, %v", device.label, pending, granting, err)
		}
	}
	if world.store.callCount("UploadWraps") != 0 || world.store.callCount("ClaimGeneration") != 0 {
		t.Fatalf("a device that may not deliver or rotate did")
	}
	a, c := world.flows[world.a], world.flows[world.c]
	pending, granting, err := c.client.KeyDeliveryPending(world.ctx, world.repoId)
	if err != nil || !pending || !granting || c.client.PendingCommitWait(granting) != 0 {
		t.Errorf("the signer: pending %t, granting %t, waits %s, %v", pending, granting, c.client.PendingCommitWait(granting), err)
	}
	pending, granting, err = a.client.KeyDeliveryPending(world.ctx, world.repoId)
	if err != nil || !pending || granting || a.client.PendingCommitWait(granting) != sidecar.DefaultGkmSettings().PendingCommitDelay {
		t.Errorf("a writer: pending %t, granting %t, waits %s, %v", pending, granting, a.client.PendingCommitWait(granting), err)
	}
	if err := c.client.SyncRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	deliveries := world.deliveriesTo(second, 1, d)
	if len(deliveries) != 1 || deliveries[0].SignerId != world.c.id || sidecar.GkmDeliveryKind(deliveries[0].Body.GetDeliveryKind()) != sidecar.GkmDeliveryLate {
		t.Fatalf("the first wrap by the admission's signer: %d deliveries", len(deliveries))
	}
	if err := world.flows[d].client.SyncRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	world.requireHeld(second, 1, d)
	// it stands now, and nobody else has a delivery to make
	if err := a.client.SyncRepo(world.ctx, world.repoId); err != nil || len(world.deliveriesTo(second, 1, d)) != 1 {
		t.Errorf("a writer's sync after it: %v", err)
	}
	if len(a.alarms) != 0 || len(c.alarms) != 0 {
		t.Errorf("a first wrap alarmed")
	}
}

// A device's key is read for the repo that the wrap is of, by which a client in the middle of a move knows the stores to ask:
// a rotation's many, and a first wrap's one.
func TestADevicesKeyIsReadForTheRepoOfItsWrap(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_CONFIG)
	d := world.admitReader("d")
	d.row.AdmissionSigners = [][]byte{world.c.id.Bytes()}
	world.stateFor()
	if err := world.flows[world.c].client.SyncRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	if _, err := world.flows[world.a].client.RotateRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	if world.store.callCount("ReaderKey") == 0 || world.store.callCount("ReaderKeys") == 0 {
		t.Fatalf("keys were read %d times for one device and %d times for many", world.store.callCount("ReaderKey"), world.store.callCount("ReaderKeys"))
	}
	world.store.stateLock.Lock()
	defer world.store.stateLock.Unlock()
	for _, repoId := range world.store.readerKeyRepoIds {
		if repoId != world.repoId {
			t.Errorf("a device's key was read for repo %s, not %s", repoId, world.repoId)
		}
	}
}

// gkm's pending hint: a writer that did not sign the admission waits PendingCommitDelay on the clock, then delivers the
// first wrap, and a second hint in that time starts no second run.
func TestAPendingHintDeliversAfterItsDelay(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	a := world.flows[world.a]
	d := world.admitReader("d")
	second := world.stateFor()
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
	notice := sidecar.PushNotice{Topic: sidecar.PushTopicGkm, Version: 1, Kind: uint32(protocol.MessageType_GKM_HINT), Hint: hint}
	// the run's sync delivers, and its pending pass then asks gkm for the generations again
	delivered := make(chan struct{})
	world.store.plantHook("a", "UploadWraps", func() {
		world.store.plantHook("a", "Generations", func() { close(delivered) })
	})
	hints.Receive(notice)
	// its wait is a timer on the clock, PendingCommitDelay from now
	due := world.clock.Now().Add(sidecar.DefaultGkmSettings().PendingCommitDelay)
	for {
		timers, added := world.clock.WatchTimers()
		if slices.ContainsFunc(timers, func(at time.Time) bool { return at.Equal(due) }) {
			break
		}
		<-added
	}
	hints.Receive(notice)
	if world.store.callCount("UploadWraps") != 0 {
		t.Fatalf("a writer that did not sign the admission delivered before its delay")
	}
	world.advance(sidecar.DefaultGkmSettings().PendingCommitDelay)
	<-delivered
	if deliveries := world.deliveriesTo(second, 1, d); len(deliveries) != 1 || deliveries[0].SignerId != world.a.id || world.store.callCount("UploadWraps") != 1 {
		t.Errorf("after the delay: %d deliveries in %d uploads", len(deliveries), world.store.callCount("UploadWraps"))
	}
}
