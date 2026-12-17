package gkmschedule

// FS-15, FS-20, FS-24 and FS-104 on v0's deliveries (QD-1086; owner decisions 610 and 627; §22.8's four rows, §10.4's
// "MLS is Later", §10.7's v0 flows): gkm's group client with no MLS engine against gkmservice's engine with the MLS
// wire off (GkmServiceSettings.DraftMls false, FsKeysV0), so every group key RK_g goes by KeyDelivery wraps alone. A
// creation stages its first generation's wraps, a new holder takes a LATE delivery, a removal is the REMOVE rotation
// to every remaining holder, and a resync fetches deliveries; gkm keeps no epochs, Welcomes, KeyPackages, GroupInfo
// or acks, and gkm:<group_id> is versioned by generation alone. Each schedule fixes its order and makes its
// interleavings at the transport and gkm's store, as the MLS schedules beside it do, which stay for the design MLS
// returns with (DESIGN-DEFER.md's keys-mls):
//
//   - FS-15: an agent removed with every member device offline, an agent's REMOVE rotation by ReaderWraps reopening
//     the gate, each returning device taking it by its ReaderWrap and the removed one reaching nothing of it; two
//     writers' rotations racing for g+1, one gen/<g+1> and every holder converging; kills before and after the wrap
//     and gen/ writes of a REMOVE rotation, the writer and gkm restarted, one REMOVE generation; a claim's lost
//     answer and a killed claim resumed on another gkm instance (FsKeysScheduleLostAndKilledClaims on v0's worlds);
//     a rotator at a stale tip claiming nothing, and gkm refusing a claim pinned below its parent's auth;
//   - FS-20: a rotation claimed and its rotator killed at once, then every member device lost: code-only recovery
//     opens the newest generation and the ladder from the member's RecoveryWraps, and the REMOVE rotation past the
//     lost devices, which the recovered device runs, is the first new generation and reaches neither; KF1's creator
//     killed before its creation leaves, as its answer is lost, and between the group and generation 1's deliveries,
//     the last with the creator's only device lost too, leaving the repo keying;
//   - FS-24: an idle writer told pending and wrap-pending on its per-client topic at an unchanged generation when a
//     reader joins and asks, and again after a Redis loss, its late delivery done at once; a rotation raising
//     gkm:<group_id> at its generation;
//   - FS-104: FsKeysScheduleDeliveryAuthority's shapes with no leaf: the rotation past a poisoned generation is a
//     wrapped REMOVE rotation every other holder takes by its ReaderWrap; its twin, honest late deliveries judged
//     valid by every member and the oracle, nothing rotating or alarming.

import (
	"bytes"
	"errors"
	"net/http"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/gkmservice"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// newWorld's worlds with the MLS wire off, as v0 runs (owner decision 610): every device added after holds no MLS
// engine, so its client keys the repo by deliveries alone.
func FsKeysV0(newWorld FsKeysNewWorld) FsKeysNewWorld {
	return func(kind protocol.RepoKind) *FsKeysWorld {
		world := newWorld(kind)
		world.Reconfigure(func(settings *gkmservice.GkmServiceSettings) { settings.DraftMls = false })
		return world
	}
}

// Fails a schedule whose world runs the MLS wire: v0's schedules check what deliveries alone do.
func (self *FsKeysWorld) requireV0() {
	self.t.Helper()
	if self.engineSettings.DraftMls {
		self.t.Fatal("a v0 schedule on a world with the MLS wire on")
	}
}

// Whether device opens generation of the world's repo by its client, and the key it opens is gen/<generation>'s.
func (self *FsKeysWorld) holdsGeneration(device *FsKeysDevice, generation uint64) error {
	self.t.Helper()
	key, err := device.Client.RepoKey(self.Ctx, self.RepoId, generation)
	if err != nil {
		return err
	}
	if !bytes.Equal(key.Commitment(), self.Generation(generation).Rotate.GetCommitment()) {
		return errors.New("the key it opens is not gen/'s")
	}
	return nil
}

// A device's sync and its read of the repo's current generation, which must be generation.
func (self *FsKeysWorld) convergesOn(device *FsKeysDevice, generation uint64) {
	self.t.Helper()
	self.Again(device.Label+"'s sync", func() error { return device.Client.SyncRepo(self.Ctx, self.RepoId) })
	key, err := device.Client.CurrentRepoKey(self.Ctx, self.RepoId)
	if err != nil {
		self.Fail("%s reads no current generation: %v", device.Label, err)
		return
	}
	if key.Generation() != generation || !bytes.Equal(key.Commitment(), self.Generation(generation).Rotate.GetCommitment()) {
		self.Fail("%s reads generation %d, not gen/%d", device.Label, key.Generation(), generation)
	}
}

// The newest generation of the world's repo device's ReaderKeys open from every ReaderWrap gkm holds: what a removed
// device, fetching everything, reaches with no MLS state.
func (self *FsKeysWorld) deliveryReach(device *FsKeysDevice) uint64 {
	self.t.Helper()
	keys := device.CopyReaderKeys()
	reach := uint64(0)
	for generation := uint64(1); generation <= uint64(self.GenerationCount()); generation += 1 {
		if self.opensDelivery(self.GroupId, generation, sidecar.GkmWrapTypeReader, device.SidecarId().Bytes(), keys) {
			reach = generation
		}
	}
	return reach
}

// FS-15: x is revoked while every member device is offline, the agent d alone taking the state. d's EnsureWritable
// rotates REMOVE by ReaderWraps to every remaining holder, a, b and the read_only c, and none to x, with no leaf_wrap;
// the gate reopens at the REMOVE generation. Each member device returns, takes the state and the generation by its
// ReaderWrap, with no commit to wait on; x, fetching every delivery gkm holds, opens generation 1 and nothing of 2.
func FsKeysScheduleV0RemovalWithEveryDeviceOffline(t FsKeysT, newWorld FsKeysNewWorld) {
	world := newWorld(protocol.RepoKind_REPO_KIND_GENERAL)
	world.requireV0()
	a := world.AddMember("a", false)
	b := world.AddMember("b", false)
	c := world.AddMember("c", true)
	x := world.AddMember("x", false)
	d := world.AddAgent("d")
	world.Grant(true, a, b, x, d)
	world.Grant(false, c)
	world.Admin(a)
	world.Advance()
	world.Publish()
	world.Create(a)
	for _, device := range []*FsKeysDevice{b, c, x, d} {
		world.Again(device.Label+"'s first wrap", func() error {
			_, err := device.Client.CurrentRepoKey(world.Ctx, world.RepoId)
			return err
		})
	}

	world.Revoke(x)
	for _, device := range []*FsKeysDevice{a, b, c, x} {
		device.Offline = true
	}
	view := world.Advance()
	var key2 *sidecar.EvsRepoKey
	world.Again("the agent's rotation", func() (err error) {
		key2, err = d.Client.EnsureWritable(world.Ctx, world.RepoId)
		return err
	})
	if world.GenerationCount() != 2 {
		t.Fatalf("the agent's rotation left %d generations", world.GenerationCount())
	}
	generation2 := world.Generation(2)
	if key2.Generation() != 2 || sidecar.GkmCause(generation2.Rotate.GetCause()) != sidecar.GkmCauseRemove {
		t.Fatalf("the agent's rotation is generation %d, cause %d", key2.Generation(), generation2.Rotate.GetCause())
	}
	if generation2.Rotate.GetLeafWrap() != nil {
		t.Errorf("a v0 rotation wrote a leaf_wrap")
	}
	if !sidecar.GkmGatePasses(view, world.RepoId, generation2.Rotate.GetAuth(), world.GenerationTime(generation2), world.Clock.Now()) {
		t.Errorf("the gate does not reopen at the REMOVE generation")
	}
	recipients := world.WrapRecipients(2)
	for _, device := range []*FsKeysDevice{a, b, c} {
		if !recipients[device.SidecarId()] {
			t.Errorf("no ReaderWrap of generation 2 to %s", device.Label)
		}
	}
	if recipients[x.SidecarId()] {
		t.Fatalf("a ReaderWrap of generation 2 to the removed device")
	}
	if world.EpochObject(0) != nil || world.EpochObject(1) != nil {
		t.Errorf("gkm holds an epoch in v0")
	}

	// the member devices return one at a time, the read_only one first: each takes generation 2 by its ReaderWrap
	for _, device := range []*FsKeysDevice{c, a, b} {
		device.Offline = false
		device.Take(world.Log.Tip())
		world.convergesOn(device, 2)
	}
	if count := world.GenerationCount(); count != 2 {
		t.Errorf("the returning devices rotated again: %d generations", count)
	}
	if reached := world.deliveryReach(x); reached != 1 {
		t.Errorf("the removed device reaches generation %d", reached)
	}
	if fsKeysAlarmCount(a, b, c, d) != 0 {
		t.Errorf("the removal alarmed")
	}
}

// FS-15: the member device a's rotation and the agent d's race for gen/2, the agent's claim held at the transport
// while a rotates and claims: one gen/2, a's, the agent's 412 judged and adopted, since it covers what the agent rotated
// for, and every holder converging on it.
func FsKeysScheduleV0RotationRace(t FsKeysT, newWorld FsKeysNewWorld) {
	world := newWorld(protocol.RepoKind_REPO_KIND_GENERAL)
	world.requireV0()
	a := world.AddMember("a", false)
	b := world.AddMember("b", false)
	d := world.AddAgent("d")
	world.Grant(true, a, b, d)
	world.Admin(a)
	world.Advance()
	world.Publish()
	world.Create(a)
	world.Again("the agent's first wrap", func() error {
		_, err := d.Client.CurrentRepoKey(world.Ctx, world.RepoId)
		return err
	})
	var memberKey *sidecar.EvsRepoKey
	held := false
	d.Transport.Before = func(request *http.Request) FsKeysFault {
		if request.Method != http.MethodPost || !FsKeysGenerationClaim(request.URL.Path, 2) || held {
			return FsKeysFaultNone
		}
		held = true
		key, err := a.Client.RotateRepo(world.Ctx, world.RepoId)
		if err != nil {
			t.Errorf("the member device's rotation: %v", err)
		}
		memberKey = key
		return FsKeysFaultNone
	}
	agentKey, err := d.Client.RotateRepo(world.Ctx, world.RepoId)
	d.Transport.Before = nil
	if err != nil {
		t.Fatalf("the agent's rotation: %v", err)
	}
	if !held || memberKey == nil {
		t.Fatal("the race did not happen")
	}
	if world.GenerationCount() != 2 {
		t.Fatalf("gkm holds %d generations", world.GenerationCount())
	}
	if agentKey.Generation() != 2 || !bytes.Equal(agentKey.Commitment(), memberKey.Commitment()) {
		t.Errorf("the agent did not adopt the winner")
	}
	if !bytes.Equal(world.Generation(2).Rotate.GetCommitment(), memberKey.Commitment()) {
		t.Errorf("gen/2 is not the member device's")
	}
	for _, device := range []*FsKeysDevice{a, b, d} {
		world.convergesOn(device, 2)
	}
}

// FS-15's lost and killed claims on v0's worlds: FsKeysScheduleLostAndKilledClaims, whose pending run commits nothing
// and joins no one with no MLS engine.
func FsKeysScheduleV0LostAndKilledClaims(t FsKeysT, newWorld FsKeysNewWorld) {
	FsKeysScheduleLostAndKilledClaims(t, func(kind protocol.RepoKind) *FsKeysWorld {
		world := newWorld(kind)
		world.requireV0()
		return world
	})
}

// FS-15, 6.6's stale tip on v0: b, its state left behind while a rotates at a newer one, refuses to claim past gen/2,
// whose pin is above its tip (ErrGkmAuthAhead); gkm refuses a claim of gen/3 pinned below gen/2's auth; and once b
// takes the newest state it takes gen/2 by its ReaderWrap and claims nothing, and its next rotation claims gen/3.
func FsKeysScheduleV0StaleTipClaimRefused(t FsKeysT, newWorld FsKeysNewWorld) {
	world := newWorld(protocol.RepoKind_REPO_KIND_GENERAL)
	world.requireV0()
	a := world.AddMember("a", false)
	b := world.AddMember("b", false)
	world.Grant(true, a, b)
	world.Admin(a)
	world.Advance()
	world.Publish()
	world.Create(a)
	world.convergesOn(b, 1)
	stale := world.Log.Tip()
	b.Offline = true
	c := world.AddAgent("c")
	world.Grant(false, c)
	world.Advance()
	world.Publish()
	if key, err := a.Client.RotateRepo(world.Ctx, world.RepoId); err != nil || key.Generation() != 2 {
		t.Fatalf("a's rotation at the newer state: %v", err)
	}
	b.Offline = false
	if _, err := b.Client.RotateRepo(world.Ctx, world.RepoId); !errors.Is(err, sidecar.ErrGkmAuthAhead) {
		t.Errorf("a rotation at a stale tip: %v", err)
	}
	if world.GenerationCount() != 2 {
		t.Fatalf("a stale rotator claimed: %d generations", world.GenerationCount())
	}
	if status := world.InjectRotation(a, stale.Pin(), sidecar.GkmCauseRequest, false); status != http.StatusForbidden {
		t.Errorf("a claim pinned below gen/2's auth: %d", status)
	}
	if world.GenerationCount() != 2 {
		t.Fatalf("the refused claim stands")
	}
	b.Take(world.Log.Tip())
	if key, err := b.Client.RotateRepo(world.Ctx, world.RepoId); err != nil || key.Generation() != 2 || world.GenerationCount() != 2 {
		t.Errorf("b's first rotation at the newest state: %v", err)
	}
	if key, err := b.Client.RotateRepo(world.Ctx, world.RepoId); err != nil || key.Generation() != 3 {
		t.Errorf("b's rotation at the newest state: %v", err)
	}
	world.convergesOn(c, 3)
}

// FS-15's kills on v0's deliveries: for the wrap and gen/ writes of the agent w's REMOVE rotation past x's
// revocation, before the write leaves and after gkm took it with its answer lost, w killed there: from then on every
// request of its process fails, and gkm dies with it. Their restarts, gkm's on another instance over the same stores,
// resume from w's keychain draft: one REMOVE generation, its commitment the draft's, the deliveries the killed run
// staged standing under the same bytes, a and b converging and x reaching nothing of it.
func FsKeysScheduleV0KillsBetweenWrites(t FsKeysT, newWorld FsKeysNewWorld) {
	for _, kill := range []struct {
		segment string
		after   bool
	}{{"wraps", false}, {"wraps", true}, {"gen", false}, {"gen", true}} {
		name := kill.segment
		if kill.after {
			name += " after"
		}
		world := newWorld(protocol.RepoKind_REPO_KIND_GENERAL)
		world.requireV0()
		a := world.AddMember("a", false)
		b := world.AddMember("b", false)
		x := world.AddMember("x", false)
		w := world.AddAgent("w")
		world.Grant(true, a, b, x, w)
		world.Admin(a)
		world.Advance()
		world.Publish()
		world.Create(a)
		for _, device := range []*FsKeysDevice{b, x, w} {
			world.Again(name+": "+device.Label+"'s first wrap", func() error {
				_, err := device.Client.CurrentRepoKey(world.Ctx, world.RepoId)
				return err
			})
		}
		world.Revoke(x)
		x.Offline = true
		world.Advance()
		dead := false
		w.Transport.Before = func(request *http.Request) FsKeysFault {
			if dead {
				return FsKeysFaultFailBefore
			}
			parts := strings.Split(request.URL.Path, "/")
			if request.Method == http.MethodPost && 5 < len(parts) && parts[2] == "groups" && parts[4] == kill.segment {
				dead = true
				if kill.after {
					return FsKeysFaultDropAnswer
				}
				return FsKeysFaultFailBefore
			}
			return FsKeysFaultNone
		}
		if _, err := w.Client.EnsureWritable(world.Ctx, world.RepoId); err == nil {
			t.Errorf("%s: a rotation whose process died answered", name)
		}
		if !dead {
			t.Fatalf("%s: the kill never came", name)
		}
		if !w.HoldsRotateDraft() {
			t.Errorf("%s: the killed rotation left no draft", name)
		}
		staged := world.WrapRecipients(2)
		w.Transport.Before = nil
		world.RestartEngine()
		w.Restart()
		var key2 *sidecar.EvsRepoKey
		world.Again(name+": w's rotation after the kill", func() (err error) {
			key2, err = w.Client.EnsureWritable(world.Ctx, world.RepoId)
			return err
		})
		if count := world.GenerationCount(); count != 2 || sidecar.GkmCause(world.Generation(2).Rotate.GetCause()) != sidecar.GkmCauseRemove {
			t.Errorf("%s: %d generations past the kill", name, count)
			continue
		}
		if key2.Generation() != 2 || !bytes.Equal(key2.Commitment(), world.Generation(2).Rotate.GetCommitment()) {
			t.Errorf("%s: the restarted rotation holds generation %d, not gen/2", name, key2.Generation())
		}
		if w.HoldsRotateDraft() {
			t.Errorf("%s: the claimed rotation kept its draft", name)
		}
		recipients := world.WrapRecipients(2)
		for recipient := range staged {
			if !recipients[recipient] {
				t.Errorf("%s: a delivery the killed run staged is gone", name)
			}
		}
		if recipients[x.SidecarId()] {
			t.Errorf("%s: a ReaderWrap of the REMOVE generation to the revoked device", name)
		}
		for _, device := range []*FsKeysDevice{a, b} {
			world.convergesOn(device, 2)
		}
		if reached := world.deliveryReach(x); reached != 1 {
			t.Errorf("%s: the revoked device reaches generation %d", name, reached)
		}
	}
}

// FS-20 on v0: the member's devices a and b, the repo's writers and config writer a, the agent d reading; the
// member's binding current from the start, so generation 1 of the config group and the repo's carries its
// RecoveryWrap. a rotates the repo, its claim landing at gkm with its answer lost, and a is never heard from again;
// then every member device's state is lost. The code-only device r, admitted by the binding as the lost devices are
// revoked, anchors on its config RecoveryWrap and opens the repo's newest generation, a's, and generation 1 by the
// ladder, with no device online; its next write rotates REMOVE, the first new generation, whose deliveries reach
// neither lost device, carry the binding's RecoveryWrap and reach d by its ReaderWrap.
func FsKeysScheduleV0CodeOnlyRecovery(t FsKeysT, newWorld FsKeysNewWorld) {
	world := newWorld(protocol.RepoKind_REPO_KIND_GENERAL)
	world.requireV0()
	a := world.AddMember("a", false)
	b := world.AddMember("b", false)
	d := world.AddAgent("d")
	world.Grant(true, a, b)
	world.Grant(false, d)
	world.Admin(a)
	world.ConfigWriters(a)
	binding := world.BindRecovery("m", a)
	world.Advance()
	world.Publish()
	world.CreateConfig(a)
	world.Create(a)
	for _, groupId := range world.groupIds() {
		if !world.HoldsRecoveryWrap(groupId, 1, binding) {
			t.Fatalf("generation 1 of group %s holds no RecoveryWrap to the member's binding", groupId)
		}
	}
	world.Again("d's first wrap", func() error {
		_, err := d.Client.CurrentRepoKey(world.Ctx, world.RepoId)
		return err
	})

	// a's rotation lands at gkm and its answer is lost: a is gone
	a.Transport.Before = func(request *http.Request) FsKeysFault {
		if request.Method == http.MethodPost && FsKeysGenerationClaim(request.URL.Path, 2) {
			return FsKeysFaultDropAnswer
		}
		return FsKeysFaultNone
	}
	a.Client.RotateRepo(world.Ctx, world.RepoId)
	a.Transport.Before = nil
	if world.GenerationCount() != 2 || !world.HoldsRecoveryWrap(world.GroupId, 2, binding) {
		t.Fatalf("the crashed rotation: %d generations, the binding's RecoveryWrap of generation 2 %v", world.GenerationCount(), world.HoldsRecoveryWrap(world.GroupId, 2, binding))
	}

	// every member device's state is lost: a and b take nothing more, and §5.6 revokes them as r is admitted
	a.Offline = true
	b.Offline = true
	r := world.AddRecovered("r", binding)
	world.Grant(true, r)
	world.Revoke(a)
	world.Revoke(b)
	world.AdmitRecovered(r)
	world.Advance()
	world.Publish()
	args := world.RecoverArgs(binding)
	world.Again("the anchor", func() error { return r.Client.AnchorRecovery(world.Ctx, args) })
	world.Again("the recovery pass", func() error {
		_, err := r.Client.RunRecovery(world.Ctx, args)
		return err
	})
	if err := world.holdsGeneration(r, 2); err != nil {
		t.Errorf("the code-only device does not open the crashed rotation's generation: %v", err)
	}
	if err := world.holdsGeneration(r, 1); err != nil {
		t.Errorf("the code-only device does not open generation 1 by the ladder: %v", err)
	}

	// r's next write rotates REMOVE past the lost devices, unless its recovery pass already did
	var key *sidecar.EvsRepoKey
	world.Again("r's next write", func() (err error) {
		key, err = r.Client.EnsureWritable(world.Ctx, world.RepoId)
		return err
	})
	if world.GenerationCount() != 3 || key.Generation() != 3 {
		t.Fatalf("past the lost devices: %d generations, r writing at %d", world.GenerationCount(), key.Generation())
	}
	generation3 := world.Generation(3)
	if sidecar.GkmCause(generation3.Rotate.GetCause()) != sidecar.GkmCauseRemove || generation3.SignerId != r.SidecarId() {
		t.Errorf("the first new generation: cause %d, by %s", generation3.Rotate.GetCause(), generation3.SignerId)
	}
	recipients := world.WrapRecipients(3)
	if recipients[a.SidecarId()] || recipients[b.SidecarId()] {
		t.Errorf("the first new generation delivers to a lost device")
	}
	if !world.HoldsRecoveryWrap(world.GroupId, 3, binding) {
		t.Errorf("the first new generation carries no RecoveryWrap to the member's binding")
	}
	// a, the rotator, holds no delivery of its own; b's ReaderKeys open generation 2's, and nothing of 3
	for _, lost := range []*FsKeysDevice{a, b} {
		if reached := world.deliveryReach(lost); 2 < reached {
			t.Errorf("lost device %s reaches generation %d", lost.Label, reached)
		}
	}
	if reached := world.deliveryReach(b); reached != 2 {
		t.Errorf("lost device b reaches generation %d by its deliveries, not the crashed rotation's", reached)
	}
	world.convergesOn(d, 3)
	if len(r.Alarms) != 0 {
		t.Errorf("the recovered device alarmed: %+v", r.Alarms[0])
	}
}

// The KF1 world on v0: a creator, a second member device and an agent, all reading the repo, the creator its admin,
// each with its ReaderKey, the repo placed keying.
func newFsKeysV0CreationWorld(t FsKeysT, newWorld FsKeysNewWorld) (*FsKeysWorld, *FsKeysDevice, *FsKeysDevice, *FsKeysDevice) {
	t.Helper()
	world := newWorld(protocol.RepoKind_REPO_KIND_GENERAL)
	world.requireV0()
	creator := world.AddMember("a", false)
	member := world.AddMember("b", false)
	agent := world.AddAgent("d")
	world.Grant(true, creator, member, agent)
	world.Admin(creator)
	world.Advance()
	world.Publish()
	world.Place(creator)
	return world, creator, member, agent
}

// FS-20's KF1 legs on v0: the creator killed before its POST /gkm/groups leaves only its draft, and its restart posts
// the same bytes and finishes; a creation whose answer is lost is sent again, and one group stands; a creator killed
// between the group and generation 1's deliveries leaves the repo keying, and its restart stages them before the
// creation answers, while a creator whose only device is lost there leaves the repo keying with no delivery. Every
// repo activated has every first delivery, recovery's included, behind it.
func FsKeysScheduleV0Kf1Kills(t FsKeysT, newWorld FsKeysNewWorld) {
	createArgs := func(world *FsKeysWorld) *sidecar.GkmCreateGroupArgs {
		return &sidecar.GkmCreateGroupArgs{NetworkId: sidecar.Id(world.NetworkId), RepoId: world.RepoId, Kind: world.Kind}
	}
	finish := func(label string, world *FsKeysWorld, key *sidecar.EvsRepoKey, member *FsKeysDevice, agent *FsKeysDevice) {
		t.Helper()
		world.GroupId = key.GroupId()
		if world.FormCount() != 1 || world.GenerationCount() != 1 {
			t.Fatalf("%s: %d forms, %d generations", label, world.FormCount(), world.GenerationCount())
		}
		if !bytes.Equal(world.Generation(1).Rotate.GetCommitment(), key.Commitment()) {
			t.Errorf("%s: generation 1 is not the creation's", label)
		}
		for _, device := range []*FsKeysDevice{member, agent} {
			if !world.WrapRecipients(1)[device.SidecarId()] {
				t.Errorf("%s: generation 1 holds no ReaderWrap to %s", label, device.Label)
			}
		}
		if world.RepoState() != protocol.EvsRepoState_EVS_REPO_KEYING {
			t.Errorf("%s: the repo left keying before its activation", label)
		}
		world.Activate()
		for _, device := range []*FsKeysDevice{member, agent} {
			world.convergesOn(device, 1)
		}
	}

	// killed before its POST leaves
	world, creator, member, agent := newFsKeysV0CreationWorld(t, newWorld)
	creator.Transport.Before = func(request *http.Request) FsKeysFault {
		if fsKeysGroupCreate(request) {
			return FsKeysFaultFailBefore
		}
		return FsKeysFaultNone
	}
	if _, err := creator.Client.CreateGroup(world.Ctx, createArgs(world)); err == nil {
		t.Fatal("a creation whose POST never left answered")
	}
	if world.FormCount() != 0 || world.RepoState() != protocol.EvsRepoState_EVS_REPO_KEYING {
		t.Fatalf("a killed creation wrote a form or moved the repo")
	}
	creator.Transport.Before = nil
	creator.Restart()
	key, err := creator.Client.CreateGroup(world.Ctx, createArgs(world))
	if err != nil {
		t.Fatalf("the restarted creation: %v", err)
	}
	finish("killed before its POST", world, key, member, agent)

	// its answer lost
	world, creator, member, agent = newFsKeysV0CreationWorld(t, newWorld)
	dropped := 0
	creator.Transport.Before = func(request *http.Request) FsKeysFault {
		if fsKeysGroupCreate(request) && dropped == 0 {
			dropped += 1
			return FsKeysFaultDropAnswer
		}
		return FsKeysFaultNone
	}
	world.Again("the creation whose answer is lost", func() (err error) {
		key, err = creator.Client.CreateGroup(world.Ctx, createArgs(world))
		return err
	})
	creator.Transport.Before = nil
	if dropped != 1 {
		t.Fatalf("the creation's answer was lost %d times", dropped)
	}
	finish("its answer lost", world, key, member, agent)

	// killed between the group and generation 1's deliveries, then restarted, or its only device lost
	for _, lost := range []bool{false, true} {
		label := "killed before its deliveries"
		if lost {
			label += ", its device lost"
		}
		world, creator, member, agent = newFsKeysV0CreationWorld(t, newWorld)
		creator.Transport.Before = func(request *http.Request) FsKeysFault {
			if fsKeysFirstWraps(request) {
				return FsKeysFaultFailBefore
			}
			return FsKeysFaultNone
		}
		if _, err := creator.Client.CreateGroup(world.Ctx, createArgs(world)); err == nil {
			t.Fatalf("%s: a creation killed before its deliveries answered", label)
		}
		if world.FormCount() != 1 || world.RepoState() != protocol.EvsRepoState_EVS_REPO_KEYING {
			t.Fatalf("%s: %d forms, state %s", label, world.FormCount(), world.RepoState())
		}
		if lost {
			world.GroupId = world.onlyGroup()
			if len(world.WrapRecipients(1)) != 0 || world.RepoState() != protocol.EvsRepoState_EVS_REPO_KEYING {
				t.Errorf("%s: the repo has deliveries or left keying", label)
			}
			if _, err := agent.Client.CurrentRepoKey(world.Ctx, world.RepoId); err == nil {
				t.Errorf("%s: the agent reads a repo with no delivery", label)
			}
			continue
		}
		creator.Transport.Before = nil
		creator.Restart()
		if key, err = creator.Client.CreateGroup(world.Ctx, createArgs(world)); err != nil {
			t.Fatalf("%s: the restarted creation: %v", label, err)
		}
		finish(label, world, key, member, agent)
	}
}

// The world's repo/ state as gkm reads it.
func (self *FsKeysWorld) RepoState() protocol.EvsRepoState {
	self.t.Helper()
	for key, body := range self.objects(gkmservice.GkmEvsRepoKey(self.RepoId)) {
		if key != gkmservice.GkmEvsRepoKey(self.RepoId) {
			continue
		}
		object := &protocol.EvsRepoObject{}
		if err := proto.Unmarshal(body, object); err != nil {
			self.t.Fatal(err)
		}
		return object.GetState()
	}
	return protocol.EvsRepoState(0)
}

// How many forms gkm holds of the world's repo.
func (self *FsKeysWorld) FormCount() int {
	return len(self.objects(gkmservice.GkmFormPrefix(self.RepoId)))
}

// The group the world's repo's one form names.
func (self *FsKeysWorld) onlyGroup() sidecar.Id {
	self.t.Helper()
	for _, body := range self.objects(gkmservice.GkmFormPrefix(self.RepoId)) {
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(body, signed); err != nil {
			self.t.Fatal(err)
		}
		form := &protocol.GroupForm{}
		if err := proto.Unmarshal(signed.GetBody(), form); err != nil {
			self.t.Fatal(err)
		}
		groupId, err := sidecar.IdFromBytes(form.GetGroupId())
		if err != nil {
			self.t.Fatal(err)
		}
		return groupId
	}
	self.t.Fatal("no form")
	return sidecar.Id{}
}

// Whether a request is KF1's POST /gkm/groups.
func fsKeysGroupCreate(request *http.Request) bool {
	return request.Method == http.MethodPost && request.URL.Path == "/gkm/groups"
}

// Whether a request stages generation 1's deliveries, POST /gkm/groups/<id>/wraps/1/<c8>.
func fsKeysFirstWraps(request *http.Request) bool {
	parts := strings.Split(request.URL.Path, "/")
	return request.Method == http.MethodPost && len(parts) == 7 && parts[4] == "wraps" && parts[5] == "1"
}

// FS-24 on v0: a member device e joins the repo's readers with no generation since: the reconciler tells the idle
// writers pending, on their per-client topic, naming the group, the generation unchanged, and e's read, finding no
// delivery, asks for one late, which tells them wrap-pending naming e; the hinted writer's work,
// the pending check and the sync that answers late asks, delivers to e LATE at once, by the clock the hint went at;
// after Redis is lost the next holder change is hinted the same way, its version above every earlier one, and done
// the same way. Nothing rotates.
func FsKeysScheduleV0IdleWriterHint(t FsKeysT, newWorld FsKeysNewWorld) {
	world := newWorld(protocol.RepoKind_REPO_KIND_GENERAL)
	world.requireV0()
	a := world.AddMember("a", false)
	b := world.AddMember("b", false)
	d := world.AddAgent("d")
	world.Grant(true, a, b, d)
	world.Admin(a)
	reconciler := world.StartReconciler(nil)
	world.AwaitPass(reconciler, func() { world.Advance() })
	world.Publish()
	world.Create(a)
	world.convergesOn(d, 1)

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

// FS-24 and D-KEYS-19 on v0: the agent's rotation raises gkm:<group_id> to the repo's readers at the new generation,
// the topic's version in v0, so a reader learns of a generation with no epoch to announce it.
func FsKeysScheduleV0RotationGroupHint(t FsKeysT, newWorld FsKeysNewWorld) {
	world := newWorld(protocol.RepoKind_REPO_KIND_GENERAL)
	world.requireV0()
	a := world.AddMember("a", false)
	b := world.AddMember("b", false)
	d := world.AddAgent("d")
	world.Grant(true, a, b, d)
	world.Admin(a)
	world.Advance()
	world.Publish()
	world.Create(a)
	world.convergesOn(d, 1)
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

// FS-104's twin on v0, which must succeed: g claimed at P0 with holders {a}; at P1 the member device b is admitted and
// the agent c granted, with no shrink and no new generation; a delivers RK_g LATE to both at P1, and every member and
// the oracle judge both valid; each recipient reads g, nothing rotates and nothing alarms; after b's revocation at P2
// the P1 delivery still judges valid.
func FsKeysScheduleV0HonestLateDeliveries(t FsKeysT, newWorld FsKeysNewWorld) {
	world := newWorld(protocol.RepoKind_REPO_KIND_GENERAL)
	world.requireV0()
	a := world.AddMember("a", false)
	m := world.AddMember("m", false)
	w := world.AddMember("w", true)
	y := world.AddAgent("y")
	world.Grant(true, a, m)
	world.Grant(false, w, y)
	world.Admin(a)
	world.Advance()
	world.Publish()
	world.Create(a)
	repoId := world.RepoId
	b := world.AddMember("b", false)
	c := world.AddAgent("c")
	world.Grant(false, b, c)
	p1 := world.Advance()
	world.Publish()
	for _, recipient := range []*FsKeysDevice{b, c} {
		world.Again("the late delivery to "+recipient.Label, func() error {
			return a.Client.DeliverLate(world.Ctx, repoId, fsKeysRecipient(recipient.SidecarId()))
		})
	}
	toBs := world.Deliveries(1, b)
	toCs := world.Deliveries(1, c)
	if len(toBs) != 1 || len(toCs) != 1 {
		t.Fatalf("gkm holds %d deliveries to b and %d to c", len(toBs), len(toCs))
	}
	toB, toC := toBs[0], toCs[0]
	if pin := toB.delivery(t).GetAuth(); pin.GetVersion() != p1.Pin().GetVersion() {
		t.Fatalf("the late delivery is pinned at %d, not P1", pin.GetVersion())
	}
	judges := []*FsKeysDevice{a, m, w, b, c, y}
	world.Judged("the late delivery to the new member device", toB, sidecartest.DeliveryOracleValid, false, judges...)
	world.Judged("the late delivery to the new agent", toC, sidecartest.DeliveryOracleValid, false, judges...)
	world.OracleHoldersAgree()
	for _, recipient := range []*FsKeysDevice{b, c} {
		world.convergesOn(recipient, 1)
	}
	world.Revoke(b)
	world.Advance()
	world.Judged("the P1 delivery after its recipient's revocation", toB, sidecartest.DeliveryOracleValid, false, a, m, w, c, y)
	if world.GenerationCount() != 1 || fsKeysAlarmCount(world.Devices...) != 0 {
		t.Errorf("valid late deliveries rotated or alarmed: %d generations, %d alarms", world.GenerationCount(), fsKeysAlarmCount(world.Devices...))
	}
}

// FS-104 on v0: see FsKeysScheduleDeliveryAuthority's header, every shape kept but the leaves: the delivery to the new
// member device is all it takes to read, and the rotation past the poisoned generation is a wrapped REMOVE rotation
// every other holder takes by its ReaderWrap, the recipient of the poisoned delivery among them.
func FsKeysScheduleV0DeliveryAuthority(t FsKeysT, newWorld FsKeysNewWorld) {
	world := newWorld(protocol.RepoKind_REPO_KIND_GENERAL)
	world.requireV0()
	a := world.AddMember("a", false)
	m := world.AddMember("m", false)
	w := world.AddMember("w", true)
	x := world.AddMember("x", false)
	behind := world.AddMember("l", false)
	y := world.AddAgent("y")
	world.Grant(true, a, m, x)
	world.Grant(false, w, behind, y)
	world.Admin(a)
	p0 := world.Advance()
	world.Publish()
	world.Create(a)
	repoId := world.RepoId
	for _, device := range []*FsKeysDevice{m, w, x, y} {
		world.Again(device.Label+"'s first wrap", func() error {
			_, err := device.Client.CurrentRepoKey(world.Ctx, repoId)
			return err
		})
	}

	// P1: a member device and two agents are admitted, no shrink and no new generation; the device whose log trails
	// takes nothing from here on
	behind.Offline = true
	b := world.AddMember("b", false)
	c := world.AddAgent("c")
	c2 := world.AddAgent("c2")
	world.Grant(false, b, c, c2)
	p1 := world.Advance()
	world.Publish()
	for _, recipient := range []*FsKeysDevice{b, c} {
		if err := a.Client.DeliverLate(world.Ctx, repoId, fsKeysRecipient(recipient.SidecarId())); err != nil {
			t.Fatalf("the late delivery to %s: %v", recipient.Label, err)
		}
	}
	toBs := world.Deliveries(1, b)
	toCs := world.Deliveries(1, c)
	if len(toBs) != 1 || len(toCs) != 1 {
		t.Fatalf("gkm holds %d deliveries to b and %d to c", len(toBs), len(toCs))
	}
	toB, toC := toBs[0], toCs[0]
	if pin := toC.delivery(t).GetAuth(); pin.GetVersion() != p1.Pin().GetVersion() {
		t.Fatalf("the late delivery is pinned at %d, not P1", pin.GetVersion())
	}
	judges := []*FsKeysDevice{a, m, w, x, b, c, y}
	world.Judged("the late delivery to the new member device", toB, sidecartest.DeliveryOracleValid, false, judges...)
	world.Judged("the late delivery to the new agent", toC, sidecartest.DeliveryOracleValid, false, judges...)
	world.OracleHoldersAgree()
	for _, recipient := range []*FsKeysDevice{b, c} {
		world.convergesOn(recipient, 1)
	}
	if world.GenerationCount() != 1 || fsKeysAlarmCount(world.Devices...) != 0 {
		t.Fatalf("valid late deliveries rotated or alarmed: %d generations, %d alarms", world.GenerationCount(), fsKeysAlarmCount(world.Devices...))
	}
	// a member whose log ends at P0 waits for a delivery pinned at P1
	world.Judged("a pin above the judge's tip", toC, sidecartest.DeliveryOracleWaits, false, behind)

	// signed at P0, before its recipient's admission: invalid for every verifier
	beforeAdmission := world.SealDelivery(a, 1, c2, p0.Pin(), world.Clock.Now())
	world.Judged("a delivery pinned before its recipient's admission", beforeAdmission, sidecartest.DeliveryOracleInvalid, false, judges...)

	// replayed past a colluding gkm: as the winner of a late delivery's path for m, x and b, and among its own
	// deliveries for c2; each holds generation 1 as poisoned and alarms naming a
	for _, device := range []*FsKeysDevice{m, x, b} {
		world.Collude(device, beforeAdmission)
		if err := device.Client.DeliverLate(world.Ctx, repoId, fsKeysRecipient(c2.SidecarId())); err != nil {
			t.Fatalf("%s's late delivery under a colluding gkm: %v", device.Label, err)
		}
		device.Transport.Respond = nil
		if !device.refusedDelivery(a, 1) {
			t.Errorf("%s raised no refusal naming the signer: %+v", device.Label, device.Alarms)
		}
	}
	world.Collude(c2, beforeAdmission)
	if _, err := c2.Client.CurrentRepoKey(world.Ctx, repoId); err == nil {
		t.Errorf("the recipient read by a delivery pinned before its admission")
	}
	c2.Transport.Respond = nil
	if !c2.refusedDelivery(a, 1) {
		t.Errorf("the recipient raised no refusal naming the signer: %+v", c2.Alarms)
	}
	// a writer among them rotates REMOVE past the poisoned generation, with no shrink in the log, by ReaderWraps
	key2, err := m.Client.EnsureWritable(world.Ctx, repoId)
	if err != nil {
		t.Fatalf("the rotation past the poisoned generation: %v", err)
	}
	generation2 := world.Generation(2)
	if key2.Generation() != 2 || sidecar.GkmCause(generation2.Rotate.GetCause()) != sidecar.GkmCauseRemove || generation2.SignerId != m.SidecarId() {
		t.Fatalf("the rotation past the poisoned generation: generation %d, cause %d", key2.Generation(), generation2.Rotate.GetCause())
	}
	if generation2.Rotate.GetLeafWrap() != nil {
		t.Errorf("a v0 rotation wrote a leaf_wrap")
	}
	// those that saw the poison take generation 2 by their ReaderWraps and raise nothing more
	alarmsBefore := fsKeysAlarmCount(x, b, c2)
	for _, device := range []*FsKeysDevice{x, b, c2} {
		world.Again(device.Label+"'s sync", func() error { return device.Client.SyncRepo(world.Ctx, repoId) })
		world.Again(device.Label+"'s read of generation 2", func() error {
			_, err := device.Client.RepoKey(world.Ctx, repoId, 2)
			return err
		})
	}
	if raised := fsKeysAlarmCount(x, b, c2) - alarmsBefore; raised != 0 {
		t.Errorf("following the rotation past the poison raised %d alarms", raised)
	}
	world.OracleHoldersAgree()

	// P2: b is revoked, and an agent with no delivery yet is admitted. The P1 delivery to b still judges valid
	e := world.AddAgent("e")
	world.Grant(false, e)
	world.Revoke(b)
	p2 := world.Advance()
	world.Publish()
	afterRevocation := []*FsKeysDevice{a, m, w, x, c, y}
	world.Judged("the P1 delivery after its recipient's revocation", toB, sidecartest.DeliveryOracleValid, false, afterRevocation...)
	if fsKeysAlarmCount(a, w, c, y) != 0 {
		t.Errorf("a delivery valid at its own state alarmed after its recipient's revocation")
	}

	// each of these is invalid for every verifier, and the honest gkm stores none
	now := world.Clock.Now()
	refused := func(label string, sender *FsKeysDevice, delivery *FsKeysDelivery, fork bool, devices ...*FsKeysDevice) {
		t.Helper()
		world.Judged(label, delivery, sidecartest.DeliveryOracleInvalid, fork, devices...)
		if status := world.UploadDelivery(sender, delivery); status == http.StatusCreated || status == http.StatusOK {
			t.Errorf("%s: gkm stored it (%d)", label, status)
		}
	}
	refused("a pin off the chain", a, world.SealDelivery(a, 2, e, sidecartest.FakeGkmForkPin(p2.Pin().GetVersion()), now), true, afterRevocation...)
	refused("a STAGED delivery carrying an auth", m, world.SealStagedWithAuth(m, 2, e, p2.Pin(), now), false, afterRevocation...)
	refused("a STAGED delivery by another than the claim's signer", a, world.SealDelivery(a, 2, c, nil, time.Time{}), false, afterRevocation...)
	refused("a delivery by a read_only device", w, world.SealDelivery(w, 2, e, p2.Pin(), now), false, afterRevocation...)

	// P3: x and y are revoked. A delivery x signs at P3, and one to y at P3, are invalid
	world.Revoke(x)
	world.Revoke(y)
	p3 := world.Advance()
	afterRevocations := []*FsKeysDevice{a, m, w, c}
	refused("a signer revoked before its pin", x, world.SealDelivery(x, 2, e, p3.Pin(), now), false, afterRevocations...)
	refused("a recipient revoked before its pin", a, world.SealDelivery(a, 2, y, p3.Pin(), now), false, afterRevocations...)

	// the device whose log trailed reaches the tip, and judges what it waited for
	behind.Offline = false
	behind.Take(world.Log.Tip())
	world.Judged("the delivery a member waited for", toC, sidecartest.DeliveryOracleValid, false, behind)

	// a member whose previous base passed a delivery's pin judges nothing of it, while its recipient still opens it
	world.Retain(p2.Pin().GetVersion())
	world.Judged("a pin before the judge's previous base", toC, sidecartest.DeliveryOracleNotJudged, false, a, m, w, c)
	if !world.OpensWrapOf(c, 1, c.CopyReaderKeys()) {
		t.Errorf("the recipient no longer opens a delivery nobody judges")
	}
}
