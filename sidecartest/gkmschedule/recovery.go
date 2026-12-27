package gkmschedule

// FS-20 and FS-22 on T2 (KEYS-M2-27, KEYS-M2-28; FI-12, I-15, FI-3; §10.7's KF1, D-KEYS-18, §10.8's Recovery, §7.9's
// anchor, compromise clause and rebind row, DESIGN-DETAILS 6.2.4's KF1 crash row and its Recovery), against gkmservice's
// engine, the world holding the member's recovery binding and the network's config group:
//
//   - a rotation is claimed and its rotator killed as it lands, then every member device is lost: the device the
//     member's recovery code admits fetches only its wraps before admission, anchors on the config group's RK_g, and
//     opens the newest generation of each group and the ladder below it from the member's RecoveryWraps, with no device
//     online; with the lost devices revoked, its rotation past them is the first new generation, cause REMOVE, which
//     they reach nothing of; with them not yet revoked, it rotates nothing until they are;
//   - KF1's creator killed before its creation leaves, as its answer is lost, and between the group and generation 1's
//     deliveries, the last with the creator's only device lost too: each restart resumes with the same bytes, one group
//     stands, no content can predate the deliveries, since the repo stays keying until they are staged, and a creator
//     whose only device is lost leaves the repo keying;
//   - FS-22: after RecoveryRebind{reason: compromise} the gate closes at the old generation, the member's device
//     re-wraps the newest generation to the new binding, deletes the old binding's wraps and rotates REMOVE, so the
//     old code's derived keys open nothing gkm holds and no generation past the cutover; the twin, a routine rebind,
//     leaves the gate open and rotates REQUEST.
//
// FS-22's --compromise plan and its since_n clamp, and a personal network's last device enrolling its replacement,
// are TEAM's and CORE's; the content keys a generation derives (path tokens, file keys) are evs's, and a key that
// does not open RK_g derives none.

import (
	"bytes"
	"net/http"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The recovery world: the member's devices a, its config writer and the repo's admin, and b, both holders of
// both groups and writers of the repo; the agent d reading the repo; the member's binding, current from the start, so generation 1 of each
// group carries its RecoveryWrap.
func newFsKeysRecoveryWorld(t FsKeysT, newWorld FsKeysNewWorld) (*FsKeysWorld, *FsKeysDevice, *FsKeysDevice, *FsKeysDevice, *FsKeysRecoveryBinding) {
	t.Helper()
	world := newWorld(protocol.RepoKind_REPO_KIND_GENERAL)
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
	world.DeliverPendingIn(a, world.ConfigRepoId)
	world.Create(a)
	world.DeliverPending(a)
	world.convergesOn(d, 1)
	for _, groupId := range world.groupIds() {
		if !world.HoldsRecoveryWrap(groupId, 1, binding) {
			t.Fatalf("generation 1 of group %s holds no RecoveryWrap to the member's binding", groupId)
		}
		if !world.WrapRecipientsIn(groupId, 1)[b.SidecarId()] {
			t.Fatalf("generation 1 of group %s holds no ReaderWrap to b", groupId)
		}
	}
	return world, a, b, d, binding
}

// The world's two groups, the config group first.
func (self *FsKeysWorld) groupIds() []sidecar.Id {
	return []sidecar.Id{self.ConfigGroupId, self.GroupId}
}

// The world's two repos, the config repo first, in the order groupIds names their groups.
func (self *FsKeysWorld) recoveryRepoIds() []sidecar.Id {
	return []sidecar.Id{self.ConfigRepoId, self.RepoId}
}

// a rotates each group and crashes as each claim lands: gkm takes it, the answer is lost, and a never returns. The newest
// generation of each group is then a's, wrapped to b and to binding.
func (self *FsKeysWorld) rotateAndCrash(a *FsKeysDevice, b *FsKeysDevice, binding *FsKeysRecoveryBinding) {
	self.t.Helper()
	a.Transport.Before = func(request *http.Request) FsKeysFault {
		if request.Method == http.MethodPost && FsKeysGenerationClaim(request.URL.Path, 2) {
			return FsKeysFaultDropAnswer
		}
		return FsKeysFaultNone
	}
	for _, repoId := range self.recoveryRepoIds() {
		// the answer never reaches a: whatever its client concludes, a is gone
		a.Client.RotateRepo(self.Ctx, repoId)
	}
	a.Transport.Before = nil
	for _, groupId := range self.groupIds() {
		if count := self.GenerationCountIn(groupId); count != 2 {
			self.t.Fatalf("the crashed rotation of group %s: %d generations", groupId, count)
		}
		if !self.HoldsRecoveryWrap(groupId, 2, binding) || !self.WrapRecipientsIn(groupId, 2)[b.SidecarId()] {
			self.t.Fatalf("the crashed rotation of group %s is not wrapped to the member's binding and b", groupId)
		}
	}
}

// The recovered device: admitted by the member's binding, writing the repo, its wraps fetched before admission
// under recovery:<member_id> alone. It stands in the next state.
func (self *FsKeysWorld) recoveredDevice(binding *FsKeysRecoveryBinding) *FsKeysDevice {
	self.t.Helper()
	r := self.AddRecovered("r", binding)
	self.Grant(true, r)
	routes := []string{}
	r.Transport.Before = func(request *http.Request) FsKeysFault {
		routes = append(routes, request.Method+" "+request.URL.Path)
		return FsKeysFaultNone
	}
	kept, err := r.Client.FetchRecoveryWraps(self.Ctx, binding.Binding(self.MemberId), false)
	if err != nil || kept != 2 {
		self.t.Fatalf("the fetch before admission kept %d wraps: %v", kept, err)
	}
	r.Transport.Before = nil
	if len(routes) != 1 || routes[0] != "GET /gkm/recovery/"+sidecar.EvsKeyId(self.MemberId)+"/wraps" {
		self.t.Errorf("an unadmitted device called %v", routes)
	}
	return r
}

// The recovered device's anchor and one recovery pass, after which each group stands open to it at generation, with
// nothing to wait on, and its commitment is gen/<generation>'s.
func (self *FsKeysWorld) recoversAt(r *FsKeysDevice, binding *FsKeysRecoveryBinding, generation uint64) {
	self.t.Helper()
	args := self.RecoverArgs(binding)
	self.Again("the anchor", func() error { return r.Client.AnchorRecovery(self.Ctx, args) })
	var progress []*sidecar.GkmRecoveryRepo
	self.Again("the recovery pass", func() (err error) {
		progress, err = r.Client.RunRecovery(self.Ctx, args)
		return err
	})
	if len(progress) != len(self.recoveryRepoIds()) {
		self.t.Errorf("the recovery pass took %d repos", len(progress))
	}
	for _, repo := range progress {
		if repo.Generation != generation || repo.Waiting != nil {
			self.t.Errorf("repo %s after the recovery pass: %+v", repo.RepoId, repo)
		}
	}
	for index, groupId := range self.groupIds() {
		// the newest by its RecoveryWrap, and every older one by the ladder
		for older := uint64(1); older <= generation; older += 1 {
			key, err := r.Client.RepoKey(self.Ctx, self.recoveryRepoIds()[index], older)
			if err != nil {
				self.t.Errorf("the code-only device does not open generation %d of group %s: %v", older, groupId, err)
				continue
			}
			if !bytes.Equal(key.Commitment(), self.GenerationIn(groupId, older).Rotate.GetCommitment()) {
				self.t.Errorf("the code-only device opens another key as generation %d of group %s", older, groupId)
			}
		}
	}
}

// r's next write of each repo, past the revocations of lost: a REMOVE generation r signs, the first past newest in each
// group, whose deliveries reach no lost device and carry binding's RecoveryWrap.
func (self *FsKeysWorld) rotatesPastTheLost(r *FsKeysDevice, binding *FsKeysRecoveryBinding, newest uint64, lost ...*FsKeysDevice) {
	self.t.Helper()
	for index, groupId := range self.groupIds() {
		repoId := self.recoveryRepoIds()[index]
		self.Again("r's removal run", func() error { return r.Client.RunPending(self.Ctx, repoId) })
		if count := self.GenerationCountIn(groupId); uint64(count) != newest+1 {
			self.t.Fatalf("group %s past the lost devices: %d generations", groupId, count)
		}
		rotation := self.GenerationIn(groupId, newest+1)
		if sidecar.GkmCause(rotation.Rotate.GetCause()) != sidecar.GkmCauseRemove || rotation.SignerId != r.SidecarId() {
			self.t.Errorf("group %s's first new generation: cause %d, by %s", groupId, rotation.Rotate.GetCause(), rotation.SignerId)
		}
		recipients := self.WrapRecipientsIn(groupId, newest+1)
		for _, device := range lost {
			if recipients[device.SidecarId()] {
				self.t.Errorf("group %s's first new generation delivers to lost device %s", groupId, device.Label)
			}
			if reached := self.RemovedReachIn(device, groupId); newest < reached {
				self.t.Errorf("lost device %s reaches generation %d of group %s", device.Label, reached, groupId)
			}
		}
		if !self.HoldsRecoveryWrap(groupId, newest+1, binding) {
			self.t.Errorf("group %s's first new generation carries no RecoveryWrap to the member's binding", groupId)
		}
	}
}

// FS-20: a's rotation of each group lands at gkm with its answer lost, and a is never heard from again; then every
// member device's state is lost and §5.6 revokes them as the code-only device r is admitted by the binding. r, which
// fetched only its wraps before admission, anchors on its config RecoveryWrap and opens each group's newest generation,
// a's, and generation 1 by the ladder, with no device online; its removal run rotates REMOVE in each, the first new
// generation, whose deliveries reach neither lost device, carry the binding's RecoveryWrap and reach d by its
// ReaderWrap; and its next write takes that generation.
func FsKeysScheduleCodeOnlyRecovery(t FsKeysT, newWorld FsKeysNewWorld) {
	world, a, b, d, binding := newFsKeysRecoveryWorld(t, newWorld)
	world.rotateAndCrash(a, b, binding)
	// every member device's state is lost: a and b take nothing more
	a.Offline = true
	b.Offline = true
	r := world.recoveredDevice(binding)
	// §5.6 revokes the lost devices as the recovered device is admitted
	world.Revoke(a)
	world.Revoke(b)
	world.AdmitRecovered(r)
	world.Advance()
	world.Publish()
	world.recoversAt(r, binding, 2)
	world.rotatesPastTheLost(r, binding, 2, a, b)
	// a, the rotator, holds no delivery of its own; b's ReaderKeys open generation 2's, and nothing of 3
	for _, groupId := range world.groupIds() {
		if reached := world.RemovedReachIn(b, groupId); reached != 2 {
			t.Errorf("lost device b reaches generation %d of group %s by its deliveries, not the crashed rotation's", reached, groupId)
		}
	}
	key, err := r.Client.EnsureWritable(world.Ctx, world.RepoId)
	if err != nil || key.Generation() != 3 || world.GenerationCount() != 3 {
		t.Errorf("r's next write takes no generation 3: %v, %d generations", err, world.GenerationCount())
	}
	world.convergesOn(d, 3)
	if len(r.Alarms) != 0 {
		t.Errorf("the recovered device alarmed: %+v", r.Alarms[0])
	}
}

// FS-20 with the lost devices not yet revoked: the code-only device opens each group's newest generation as it stands,
// waits on nothing and rotates nothing, its removal run and its next write among them, since no holder dropped; their
// revocation then has its removal run rotate REMOVE past them in each group, and the agent follows.
func FsKeysScheduleCodeOnlyRecoveryBeforeTheRevocations(t FsKeysT, newWorld FsKeysNewWorld) {
	world, a, b, d, binding := newFsKeysRecoveryWorld(t, newWorld)
	a.Offline = true
	b.Offline = true
	r := world.recoveredDevice(binding)
	world.AdmitRecovered(r)
	world.Advance()
	world.Publish()
	world.recoversAt(r, binding, 1)
	for _, repoId := range world.recoveryRepoIds() {
		world.Again("r's run with nobody revoked", func() error { return r.Client.RunPending(world.Ctx, repoId) })
	}
	if key, err := r.Client.EnsureWritable(world.Ctx, world.RepoId); err != nil || key.Generation() != 1 {
		t.Errorf("r's write with nobody revoked: %v", err)
	}
	for _, groupId := range world.groupIds() {
		if count := world.GenerationCountIn(groupId); count != 1 {
			t.Fatalf("group %s rotated with nobody revoked: %d generations", groupId, count)
		}
	}
	// the lost devices are revoked: the recovered device rotates past them
	world.Revoke(a)
	world.Revoke(b)
	world.Advance()
	world.rotatesPastTheLost(r, binding, 1, a, b)
	world.convergesOn(d, 2)
	if len(r.Alarms) != 0 {
		t.Errorf("the recovered device alarmed: %+v", r.Alarms[0])
	}
}

// The KF1 world: a creator, a second member device and an agent, all reading the repo, the creator its admin,
// each with its ReaderKey, the repo placed keying.
func newFsKeysCreationWorld(t FsKeysT, newWorld FsKeysNewWorld) (*FsKeysWorld, *FsKeysDevice, *FsKeysDevice, *FsKeysDevice) {
	t.Helper()
	world := newWorld(protocol.RepoKind_REPO_KIND_GENERAL)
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

// FS-20's KF1 legs: the creator killed before its POST /gkm/groups leaves only its draft, and its restart posts
// the same bytes and finishes; a creation whose answer is lost is sent again, and one group stands; a creator killed
// between the group and generation 1's deliveries leaves the repo keying, and its restart stages them before the
// creation answers, while a creator whose only device is lost there leaves the repo keying with no delivery. Every
// repo activated has every first delivery, recovery's included, behind it.
func FsKeysScheduleKf1Kills(t FsKeysT, newWorld FsKeysNewWorld) {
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
	world, creator, member, agent := newFsKeysCreationWorld(t, newWorld)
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
	world, creator, member, agent = newFsKeysCreationWorld(t, newWorld)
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
		world, creator, member, agent = newFsKeysCreationWorld(t, newWorld)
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

// The FS-22 world: the member's devices a, the config writer and admin, and b, holders of both groups, the
// agent d, and the member's first binding, which generation 2 of the repo, a rotation by a, carries too.
func newFsKeysRebindWorld(t FsKeysT, newWorld FsKeysNewWorld) (*FsKeysWorld, *FsKeysDevice, *FsKeysDevice, *FsKeysDevice, *FsKeysRecoveryBinding) {
	t.Helper()
	world, a, b, d, old := newFsKeysRecoveryWorld(t, newWorld)
	if key, err := a.Client.RotateRepo(world.Ctx, world.RepoId); err != nil || key.Generation() != 2 {
		t.Fatalf("the rotation that wraps to the old binding: %v", err)
	}
	if !world.HoldsRecoveryWrap(world.GroupId, 2, old) {
		t.Fatalf("generation 2 carries no RecoveryWrap to the old binding")
	}
	return world, a, b, d, old
}

// FS-22: RecoveryRebind{reason: compromise}. The rebind shrinks every repo the member reads, so the gate closes at
// generation 2 (evs's 412 GATE_CLOSED for a write sealed to it); a's rebind re-wraps generation 2 to the new binding,
// deletes every wrap of the old one and rotates REMOVE in each group, so the old code's derived keys open nothing gkm
// holds, in particular no generation past the cutover, while the new code opens the newest of each.
func FsKeysScheduleCompromiseRebind(t FsKeysT, newWorld FsKeysNewWorld) {
	world, a, b, d, old := newFsKeysRebindWorld(t, newWorld)
	generation2 := world.Generation(2)
	newer := world.RebindRecovery("m'", a, true)
	view := world.Advance()
	if sidecar.GkmGatePasses(view, world.RepoId, generation2.Rotate.GetAuth(), world.GenerationTime(generation2), world.Clock.Now()) {
		t.Errorf("the gate stays open at generation 2 after a compromise rebind")
	}
	args := &sidecar.GkmRecoveryRebindArgs{MemberId: world.MemberId, New: newer.Key(), RetiredKeySha256: old.KeySha256, Compromise: true}
	if err := a.Client.RebindRecovery(world.Ctx, args); err != nil {
		t.Fatalf("the compromise rebind: %v", err)
	}
	for index, groupId := range world.groupIds() {
		newest := uint64(world.GenerationCountIn(groupId))
		rotate := world.GenerationIn(groupId, newest).Rotate
		if sidecar.GkmCause(rotate.GetCause()) != sidecar.GkmCauseRemove {
			t.Errorf("group %s's rotation after the compromise rebind: cause %d", groupId, rotate.GetCause())
		}
		if rotate.GetAuth().GetVersion() < view.Pin().GetVersion() {
			t.Errorf("group %s's rotation is pinned before the rebind", groupId)
		}
		for generation := uint64(1); generation <= newest; generation += 1 {
			if world.HoldsRecoveryWrap(groupId, generation, old) {
				t.Errorf("group %s keeps a RecoveryWrap of generation %d to the old binding", groupId, generation)
			}
		}
		if reached := world.RecoveryReach(old, groupId); reached != 0 {
			t.Errorf("the old code opens generation %d of group %s", reached, groupId)
		}
		if reached := world.RecoveryReach(newer, groupId); reached != newest {
			t.Errorf("the new code opens generation %d of group %s, not the newest, %d", reached, groupId, newest)
		}
		if index == 1 {
			newestGeneration := world.GenerationIn(groupId, newest)
			if !sidecar.GkmGatePasses(world.Log.Tip(), world.RepoId, newestGeneration.Rotate.GetAuth(), world.GenerationTime(newestGeneration), world.Clock.Now()) {
				t.Errorf("the gate does not reopen at the REMOVE generation")
			}
		}
	}
	// gkm serves the old binding's code nothing: every wrap of its b8 is gone
	wraps, err := a.Api.RecoveryWraps(world.Ctx, world.MemberId, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, wrap := range wraps.GetWraps() {
		if bytes.Equal(wrap.GetBindingPrefix(), old.KeySha256[:8]) {
			t.Errorf("gkm serves a wrap of the old binding, generation %d", wrap.GetGeneration())
		}
	}
	for _, device := range []*FsKeysDevice{b, d} {
		if err := device.Client.SyncRepo(world.Ctx, world.RepoId); err != nil {
			t.Fatalf("%s's sync: %v", device.Label, err)
		}
		if key, err := device.Client.CurrentRepoKey(world.Ctx, world.RepoId); err != nil || key.Generation() != uint64(world.GenerationCount()) {
			t.Errorf("%s does not follow to the REMOVE generation: %v", device.Label, err)
		}
	}
}

// FS-22's twin: a routine rebind shrinks nothing, so the gate stays open at generation 2; the rebind re-wraps to the
// new binding, deletes the old one's wraps and rotates REQUEST.
func FsKeysScheduleRoutineRebind(t FsKeysT, newWorld FsKeysNewWorld) {
	world, a, _, _, old := newFsKeysRebindWorld(t, newWorld)
	generation2 := world.Generation(2)
	newer := world.RebindRecovery("m'", a, false)
	view := world.Advance()
	if !sidecar.GkmGatePasses(view, world.RepoId, generation2.Rotate.GetAuth(), world.GenerationTime(generation2), world.Clock.Now()) {
		t.Errorf("a routine rebind closed the gate")
	}
	args := &sidecar.GkmRecoveryRebindArgs{MemberId: world.MemberId, New: newer.Key(), RetiredKeySha256: old.KeySha256}
	if err := a.Client.RebindRecovery(world.Ctx, args); err != nil {
		t.Fatalf("the routine rebind: %v", err)
	}
	for _, groupId := range world.groupIds() {
		newest := uint64(world.GenerationCountIn(groupId))
		if cause := sidecar.GkmCause(world.GenerationIn(groupId, newest).Rotate.GetCause()); cause != sidecar.GkmCauseRequest {
			t.Errorf("group %s's rotation after a routine rebind: cause %d", groupId, cause)
		}
		if reached := world.RecoveryReach(old, groupId); reached != 0 {
			t.Errorf("the old code still opens generation %d of group %s", reached, groupId)
		}
		if reached := world.RecoveryReach(newer, groupId); reached != newest {
			t.Errorf("the new code opens generation %d of group %s", reached, groupId)
		}
	}
}
