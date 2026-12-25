//go:build !sidecar_http

// KF1 on the fake gkm (KEYS-M2-21, §22.5): a repo's group, epoch 0 and generation 1, then generation 1's deliveries
// before anything activates the repo; a kill at each step resumed from the keychain; a group id another repo owns
// drawn again; then the engine's first Add commit and its joiners' Welcome joins.

package sidecar_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A bare world whose member holds a recovery identity and which an uncovered agent reads, so generation 1 owes a
// RecoveryWrap and a ReaderWrap.
func newGkmCreateWorld(t *testing.T, kind protocol.RepoKind) (*gkmFlowWorld, *gkmWorldDevice) {
	world := newGkmBareFlowWorld(t, kind)
	recoveryKeySha256 := sha256.Sum256([]byte("the member's recovery key"))
	recoveryKey, err := sidecar.LoadGkmDelegationKey(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	world.members[0].RecoveryKeySha256 = recoveryKeySha256[:]
	world.members[0].Bindings = []*bridge.RecoveryBindingRow{{KeySha256: recoveryKeySha256[:], Signer: world.a.id.Bytes(), At: 1}}
	world.recoveryKeys[world.memberId] = &sidecar.GkmRecoveryKey{XwingPublicKey: recoveryKey.PublicKey().Bytes(), BindingKeySha256: recoveryKeySha256[:]}
	agent := world.admit("agent", sidecar.NewId())
	world.grant(false, agent)
	world.stateFor()
	world.flow(agent)
	return world, agent
}

// The args KF1 takes for the world's repo.
func (self *gkmFlowWorld) createArgs() *sidecar.GkmCreateGroupArgs {
	return &sidecar.GkmCreateGroupArgs{RepoId: self.repoId, Kind: self.repo.GetKind()}
}

// The caller cannot turn a plain general repo into a deposit target. Once the verified repo
// creation marks the inbox, its very first signed generation already carries a drop key.
func TestGkmFirstGenerationUsesTheVerifiedGroupInboxMarker(t *testing.T) {
	world, _ := newGkmCreateWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	writer := world.flows[world.a].client
	args := world.createArgs()
	args.Inbox = protocol.RepoInbox_REPO_INBOX_GROUP
	if _, err := writer.CreateGroup(world.ctx, args); !errors.Is(err, sidecar.ErrGkmMalformed) {
		t.Fatalf("unsourced inbox marker: %v", err)
	}
	world.repo.Inbox = args.Inbox
	state := world.stateFor()
	key, err := writer.CreateGroup(world.ctx, args)
	if err != nil {
		t.Fatal(err)
	}
	world.groupId = key.GroupId()
	gen := world.storedGeneration(state, 1).Rotate
	if len(gen.GetDropPublicKey()) == 0 || gen.GetDropNotAfterMs() <= world.clock.Now().UnixMilli() {
		t.Fatal("the first inbox generation lacks a current drop key")
	}
}

// CreateGroup as EvsClient.CreateRepo sequences it: the repo is activated only once CreateGroup has returned, and by
// then generation 1's recovery wrap and reader wrap stand at gkm (D-KEYS-18). Returns whether it activated.
func (self *gkmFlowWorld) createThenActivate(creator *gkmFlowDevice) (bool, error) {
	self.t.Helper()
	key, err := creator.client.CreateGroup(self.ctx, self.createArgs())
	if err != nil {
		return false, err
	}
	self.groupId = key.GroupId()
	if len(self.store.recoveryWrapPaths(self.groupId, 1)) != 1 || self.deliveryRecipients(1)["s:agent"] != sidecar.GkmDeliveryStaged {
		self.t.Errorf("the repo would activate before generation 1's wraps exist: %v", self.deliveryRecipients(1))
	}
	return true, nil
}

// KF1: the owner marker, the form, epoch 0 and gen/1 at gkm, generation 1's deliveries staged before the repo could
// activate, and the keychain holding the group's pins and RK_1 with no draft left; then the engine's first run adds
// every pending member device in one Add commit, and each joins by its Welcome.
func TestCreateGroupThenTheFirstAddCommit(t *testing.T) {
	world, _ := newGkmCreateWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	a := world.flows[world.a]
	if activated, err := world.createThenActivate(a); err != nil || !activated {
		t.Fatal(err)
	}
	tip := world.log.Tip()
	groupId, epoch, generation, err := a.client.TestPins(world.repoId)
	if err != nil || groupId != world.groupId || epoch != 0 || generation != 1 {
		t.Fatalf("the creator's pins: epoch %d, generation %d, %v", epoch, generation, err)
	}
	if world.store.groupOwnerRepoIds[world.groupId] != world.repoId || len(world.store.repoForms[world.repoId]) != 1 {
		t.Errorf("no owner marker or form at gkm")
	}
	first := world.storedGeneration(tip, 1)
	if sidecar.GkmCause(first.Rotate.GetCause()) != sidecar.GkmCauseRequest || first.Rotate.GetWrapCount() != 2 || first.SignerId != world.a.id ||
		first.Rotate.GetAuth().GetVersion() != tip.Pin().GetVersion() || !bytes.Equal(first.Rotate.GetHoldersSha256(), world.holdersSha256(tip, world.clock.Now())) {
		t.Errorf("gen/1: cause %d, wrap_count %d", first.Rotate.GetCause(), first.Rotate.GetWrapCount())
	}
	if verdict := world.memberAccepts(tip, 1, nil); !verdict.Passed() {
		t.Errorf("a member's check of gen/1: %+v", verdict)
	}
	// a second call finds the group standing and answers the same key
	again, err := a.client.CreateGroup(world.ctx, world.createArgs())
	if err != nil || again.GroupId() != world.groupId || world.store.callCount("CreateGroup") != 1 {
		t.Errorf("a second CreateGroup of the repo: %v", err)
	}

	// KF2: every pending member device in one Add commit
	for _, device := range []*gkmWorldDevice{world.b, world.c, world.p, world.x} {
		world.store.publishKeyPackages(device, 1, true)
	}
	if err := a.client.RunPending(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	if newest, _ := world.store.newestEpoch(world.groupId); newest != 1 || world.store.callCount("CommitEpoch") != 1 {
		t.Fatalf("the first Add commit: gkm at epoch %d after %d commits", newest, world.store.callCount("CommitEpoch"))
	}
	if labels := world.rosterLabels(world.engineGroup(world.a)); !slices.Equal(labels, []string{"a", "b", "c", "p", "x"}) {
		t.Errorf("the tree after the first Add commit: %v", labels)
	}
	if world.store.newestGeneration(world.groupId) != 1 {
		t.Errorf("a commit raised the generation")
	}
	for _, device := range []*gkmWorldDevice{world.b, world.c, world.p, world.x} {
		flow := world.flows[device]
		joined, err := flow.client.JoinWelcomes(world.ctx)
		if err != nil || !slices.Equal(joined, []sidecar.Id{world.repoId}) {
			t.Fatalf("%s joins: %v %v", device.label, joined, err)
		}
		_, epoch, generation, err := flow.client.TestPins(world.repoId)
		if err != nil || epoch != 1 || generation != 1 {
			t.Errorf("%s's pins after its join: epoch %d, generation %d, %v", device.label, epoch, generation, err)
		}
		if key, poisoned, found, err := flow.client.TestHeldGeneration(world.repoId, 1); err != nil || !found || key == nil || poisoned || !bytes.Equal(key.Commitment(), first.Rotate.GetCommitment()) {
			t.Errorf("%s's generation 1 after its join: %v %v", device.label, found, err)
		}
		// a second look takes nothing: the pointer is at the epoch it reached
		if joined, err := flow.client.JoinWelcomes(world.ctx); err != nil || len(joined) != 0 {
			t.Errorf("%s joins again: %v %v", device.label, joined, err)
		}
	}
	// nothing is pending now
	if pending, _, err := a.client.Pending(world.ctx, world.repoId); err != nil || !pending.Empty() {
		t.Errorf("pending after the first Add commit: %+v %v", pending, err)
	}
}

// A kill at each KF1 step resumes from the keychain, and at no step is the repo activated before generation 1's
// recovery wraps exist: before the POST lands, after it lands with every answer lost, and after the group stands
// but before its deliveries.
func TestCreateGroupResumesAfterAKillAtEachStep(t *testing.T) {
	cases := []struct {
		name  string
		plant func(world *gkmFlowWorld)
		// whether the group stands at gkm when the process dies
		formed bool
	}{
		{name: "before the POST", plant: func(world *gkmFlowWorld) { world.store.plantCount("CreateGroup", true, 3) }},
		{name: "after the POST, its answers lost", plant: func(world *gkmFlowWorld) { world.store.plantCount("CreateGroup", false, 3) }, formed: true},
		{name: "before generation 1's reader wraps", plant: func(world *gkmFlowWorld) { world.store.plant("UploadWraps", true) }, formed: true},
		{name: "before generation 1's recovery wraps", plant: func(world *gkmFlowWorld) { world.store.plant("UploadRecoveryWraps", true) }, formed: true},
	}
	for _, c := range cases {
		world, _ := newGkmCreateWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
		a := world.flows[world.a]
		c.plant(world)
		activated, err := world.createThenActivate(a)
		if activated || err == nil {
			t.Fatalf("%s: the killed creation activated the repo: %v", c.name, err)
		}
		if formed := len(world.store.groupOwnerRepoIds) == 1; formed != c.formed {
			t.Fatalf("%s: the group stands at gkm: %t", c.name, formed)
		}
		a.restart()
		activated, err = world.createThenActivate(a)
		if err != nil || !activated {
			t.Fatalf("%s: the resumed creation: %v", c.name, err)
		}
		// one group, the one the draft drew
		if len(world.store.groupOwnerRepoIds) != 1 || len(world.store.repoForms[world.repoId]) != 1 || world.store.newestGeneration(world.groupId) != 1 {
			t.Errorf("%s: a second group or generation after the resumed creation", c.name)
		}
		if groupId, _, generation, err := a.client.TestPins(world.repoId); err != nil || groupId != world.groupId || generation != 1 {
			t.Errorf("%s: the creator's pins after the resumed creation: %v", c.name, err)
		}
		if verdict := world.memberAccepts(world.log.Tip(), 1, nil); !verdict.Passed() {
			t.Errorf("%s: a member's check of gen/1: %+v", c.name, verdict)
		}
	}
}

// A creator cut short whose device was away for hours, past the 10 minutes of skew gkm takes of gen/1's time, with the
// log moved on past what it retains or not: at each step the creation resumes under the group and key it drafted, which
// for the config repo already seal the network's first head. What stands at gkm is taken as it stands, and what never
// landed is signed again.
func TestCreateGroupResumesAfterItsDeviceWasAwayForHours(t *testing.T) {
	cases := []struct {
		name  string
		plant func(world *gkmFlowWorld)
		// gkm died between its writes: the form stands and gen/1 does not
		noGeneration bool
	}{
		{name: "before the POST", plant: func(world *gkmFlowWorld) { world.store.plantCount("CreateGroup", true, 3) }},
		{name: "between the form and gen/1", plant: func(world *gkmFlowWorld) { world.store.plantCount("CreateGroup", false, 3) }, noGeneration: true},
		{name: "after the POST, its answers lost", plant: func(world *gkmFlowWorld) { world.store.plantCount("CreateGroup", false, 3) }},
		{name: "before generation 1's reader wraps", plant: func(world *gkmFlowWorld) { world.store.plant("UploadWraps", true) }},
	}
	for _, kind := range []protocol.RepoKind{protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoKind_REPO_KIND_CONFIG} {
		for _, logMoved := range []bool{false, true} {
			for _, c := range cases {
				label := fmt.Sprintf("%s, the log moved %t, %s", kind, logMoved, c.name)
				world, _ := newGkmCreateWorld(t, kind)
				// the log has come past every device's admission, as one that holds their rows has
				for world.nextPosition() <= uint64(len(world.devices)) {
					world.stateFor()
				}
				a := world.flows[world.a]
				a.mls = nil
				a.restart()
				var drafted *sidecar.EvsRepoKey
				if kind == protocol.RepoKind_REPO_KIND_CONFIG {
					var err error
					if drafted, err = a.client.DraftGroup(world.ctx, world.createArgs()); err != nil {
						t.Fatal(err)
					}
				}
				c.plant(world)
				if activated, err := world.createThenActivate(a); activated || err == nil {
					t.Fatalf("%s: the creation cut short activated the repo: %v", label, err)
				}
				if c.noGeneration {
					clear(world.store.groupGenerations)
				}
				stood := maps.Clone(world.store.groupGenerations)
				world.advance(14 * time.Hour)
				if logMoved {
					world.log.Retain(world.stateFor().Pin().GetVersion())
				}
				a.restart()
				if activated, err := world.createThenActivate(a); err != nil || !activated {
					t.Fatalf("%s: the resumed creation: %v", label, err)
				}
				if len(world.store.groupOwnerRepoIds) != 1 || len(world.store.repoForms[world.repoId]) != 1 || world.store.newestGeneration(world.groupId) != 1 {
					t.Errorf("%s: a second group, form or generation after the resumed creation", label)
				}
				first := world.store.groupGenerations[world.groupId][0]
				if generations := stood[world.groupId]; 0 < len(generations) && !proto.Equal(generations[0], first) {
					t.Errorf("%s: gen/1 is not the one that stood", label)
				}
				key, _, found, err := a.client.TestHeldGeneration(world.repoId, 1)
				if err != nil || !found || key == nil || !bytes.Equal(key.TestCommitmentOfKey(), world.storedGeneration(world.log.Tip(), 1).Rotate.GetCommitment()) {
					t.Fatalf("%s: the creator's generation 1: %v", label, err)
				}
				if drafted != nil && (key.GroupId() != drafted.GroupId() || !bytes.Equal(key.TestCommitmentOfKey(), drafted.TestCommitmentOfKey())) {
					t.Errorf("%s: the config group formed is not the one the first head is sealed under", label)
				}
				if kept, _, err := a.client.TestCreateDraft(world.repoId); err != nil || kept {
					t.Errorf("%s: the draft outlived the group's deliveries: %v", label, err)
				}
				if verdict := world.memberAccepts(world.log.Tip(), 1, nil); verdict.Refused {
					t.Errorf("%s: a member's check of gen/1: %+v", label, verdict)
				}
			}
		}
	}
}

// After a marker collision the creator draws another group id. Once a form stands,
// another authorized creator leaves it in place. An unknown repo never reaches gkm.
func TestCreateGroupDrawsAnotherIdWhenTheMarkerIsTaken(t *testing.T) {
	world, _ := newGkmCreateWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	a := world.flows[world.a]
	world.store.refuseOnce("CreateGroup", http.StatusConflict)
	if activated, err := world.createThenActivate(a); err != nil || !activated {
		t.Fatal(err)
	}
	if world.store.callCount("CreateGroup") != 2 || len(world.store.groupOwnerRepoIds) != 1 {
		t.Errorf("%d creations sent, %d groups formed", world.store.callCount("CreateGroup"), len(world.store.groupOwnerRepoIds))
	}
	if groupId, _, _, err := a.client.TestPins(world.repoId); err != nil || world.store.groupOwnerRepoIds[groupId] != world.repoId {
		t.Errorf("the creator's group is not the one gkm formed")
	}
	if _, err := world.flows[world.b].client.CreateGroup(world.ctx, world.createArgs()); !errors.Is(err, sidecar.ErrGkmGroupFormed) {
		t.Fatalf("a second creator after the first form: %v", err)
	}
	forms := world.store.repoForms[world.repoId]
	if len(forms) != 1 || !bytes.Equal(forms[0].GetSignerId(), world.a.id.Bytes()) {
		t.Fatal("the second creator changed the original form")
	}

	other := newGkmBareFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	unknown := &sidecar.GkmCreateGroupArgs{RepoId: sidecar.NewId(), Kind: protocol.RepoKind_REPO_KIND_GENERAL}
	if _, err := other.flows[other.a].client.CreateGroup(other.ctx, unknown); !errors.Is(err, sidecar.ErrGkmNoRepo) {
		t.Errorf("a creation before its RepoCreate reached the state: %v", err)
	}
	if other.store.callCount("CreateGroup") != 0 {
		t.Errorf("a refused creation reached gkm")
	}
}

// A repo any of its admins may finish: another device's creation that finds the group formed ends well once that device
// holds the group's key, and not before, since what it activated then would be sealed to a key it cannot vouch for. It
// sends gkm no second creation, and the former's own next call answers its key as ever.
func TestCreateGroupFormedByAnyTakesAnothersGroupOnceItsKeyIsHeld(t *testing.T) {
	world, _ := newGkmCreateWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	a, b := world.flows[world.a], world.flows[world.b]
	if activated, err := world.createThenActivate(a); err != nil || !activated {
		t.Fatal(err)
	}
	args := world.createArgs()
	args.FormedByAny = true
	if key, err := b.client.CreateGroup(world.ctx, args); key != nil || !errors.Is(err, sidecar.ErrGkmGroupFormed) {
		t.Fatalf("a group whose key this device does not hold: %v, %v", key, err)
	}
	world.store.publishKeyPackages(world.b, 1, true)
	if err := a.client.RunPending(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	if joined, err := b.client.JoinWelcomes(world.ctx); err != nil || len(joined) != 1 {
		t.Fatalf("b joins: %v, %v", joined, err)
	}
	for _, flow := range []*gkmFlowDevice{b, a} {
		key, err := flow.client.CreateGroup(world.ctx, args)
		if err != nil || key == nil || key.GroupId() != world.groupId {
			t.Fatalf("%s's creation over the group that stands: %v, %v", flow.label, key, err)
		}
	}
	if world.store.callCount("CreateGroup") != 1 || len(world.store.repoForms[world.repoId]) != 1 {
		t.Errorf("%d creations sent, %d forms", world.store.callCount("CreateGroup"), len(world.store.repoForms[world.repoId]))
	}

	// with no group formed yet, the finishing device forms it as its creator would
	fresh, _ := newGkmCreateWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	args = fresh.createArgs()
	args.FormedByAny = true
	key, err := fresh.flows[fresh.b].client.CreateGroup(fresh.ctx, args)
	if err != nil || key == nil || fresh.store.groupOwnerRepoIds[key.GroupId()] != fresh.repoId {
		t.Fatalf("a group none formed: %v, %v", key, err)
	}
}

// A v0 agent can form its own repo once its creation grants it admin. Ordinary write
// access cannot sign the form. The creator keeps its first key and stages deliveries for the other readers.
func TestCreateGroupByAgentRequiresFormationAuthority(t *testing.T) {
	world, agent := newGkmCreateWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	creator := world.flows[agent]
	world.grant(true, agent)
	world.stateFor()
	if _, err := creator.client.CreateGroup(world.ctx, world.createArgs()); !errors.Is(err, sidecar.ErrGkmNotWriter) {
		t.Fatalf("creation by a writer without admin: %v", err)
	}
	if kept, _, err := creator.client.TestCreateDraft(world.repoId); err != nil || kept || world.store.callCount("CreateGroup") != 0 {
		t.Fatalf("refused creation kept a draft or reached gkm: %v", err)
	}

	world.repo.Admins = []*protocol.AclRepoAdminRow{{SidecarId: agent.id.Bytes(), Signer: agent.id.Bytes(), At: world.nextPosition()}}
	view := world.stateFor()
	key, err := creator.client.CreateGroup(world.ctx, world.createArgs())
	if err != nil {
		t.Fatalf("agent's repo creation: %v", err)
	}
	world.groupId = key.GroupId()
	held, _, found, err := creator.client.TestHeldGeneration(world.repoId, 1)
	if err != nil || !found || held == nil || !bytes.Equal(held.Commitment(), key.Commitment()) {
		t.Fatalf("creator's first key: %v", err)
	}
	if first := world.storedGeneration(view, 1); first.SignerId != agent.id || first.Rotate.GetAuth().GetVersion() != view.Pin().GetVersion() {
		t.Fatal("first generation did not carry the agent's signature at its admin grant")
	}
	if len(world.store.recoveryWrapPaths(world.groupId, 1)) != 1 {
		t.Fatal("first generation lacks the member's recovery wrap")
	}
	recipients := world.deliveryRecipients(1)
	for _, device := range world.devices {
		if device != agent && recipients["s:"+device.label] != sidecar.GkmDeliveryStaged {
			t.Errorf("first generation lacks a reader wrap for %s", device.label)
		}
	}
}

// A depositor kind's gen/1 carries its drop key from the start, and the config group's creation wraps to each
// member device among the holders, which the tree does not hold yet.
func TestCreateGroupWrapsToWrappedMembersAndCarriesADropKey(t *testing.T) {
	world, _ := newGkmCreateWorld(t, protocol.RepoKind_REPO_KIND_CONFIG)
	a := world.flows[world.a]
	key, err := a.client.CreateGroup(world.ctx, world.createArgs())
	if err != nil {
		t.Fatal(err)
	}
	world.groupId = key.GroupId()
	recipients := world.deliveryRecipients(1)
	for _, label := range []string{"s:agent", "s:b", "s:c", "s:p", "s:x"} {
		if recipients[label] != sidecar.GkmDeliveryStaged {
			t.Errorf("the config group's generation 1 has no wrap for %s: %v", label, recipients)
		}
	}
	if rotate := world.storedGeneration(world.log.Tip(), 1).Rotate; 0 < len(rotate.GetDropPublicKey()) {
		t.Errorf("the config's gen/1 carries a drop key")
	}

	mailbox, _ := newGkmCreateWorld(t, protocol.RepoKind_REPO_KIND_MAILBOX)
	mailboxKey, err := mailbox.flows[mailbox.a].client.CreateGroup(mailbox.ctx, mailbox.createArgs())
	if err != nil {
		t.Fatal(err)
	}
	mailbox.groupId = mailboxKey.GroupId()
	rotate := mailbox.storedGeneration(mailbox.log.Tip(), 1).Rotate
	if len(rotate.GetDropPublicKey()) == 0 || rotate.GetDropNotAfterMs() != rotate.GetTimeMs()+sidecar.DefaultGkmSettings().DropKeyLifetime.Milliseconds() {
		t.Errorf("a mailbox's gen/1 carries no drop key")
	}
	// only the agent reads a data repo by a wrap at creation: its member devices wait for their Add
	if recipients := mailbox.deliveryRecipients(1); len(recipients) != 1 || recipients["s:agent"] != sidecar.GkmDeliveryStaged {
		t.Errorf("a data repo's generation 1 deliveries: %v", recipients)
	}
	encoded, _ := proto.Marshal(mailbox.store.repoForms[mailbox.repoId][0])
	if len(encoded) == 0 {
		t.Errorf("no form filed")
	}
}
