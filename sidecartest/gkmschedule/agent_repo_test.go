package gkmschedule

// Who forms an agent's repo's group (QD-638; §10.7's KF1, D-KEYS-18, owner decision 8, DESIGN-COMPUTE §16.6). A tagged
// agent that files the RepoCreate of a general repo forms its group itself, and wraps generation 1 to every other holder:
// no member device forms it in its place. An agents' enclave signs no GroupForm, so a device of its sponsor forms its
// repo's group (enclave_agent_repo_test.go), and here: with none online the repo stays keying until one returns, two that
// act at once leave one group, the loser discarding its draft, and a repo that is not its sponsor's is left keying with an
// alarm naming the enclave.

import (
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// An agents' enclave's repo (newGkmEnclaveAgentRepoWorld) that stands placed, keying, as evs's PUT leaves it on its
// RepoCreate.
func newPlacedGkmEnclaveAgentRepo(t *testing.T) (*FsKeysWorld, *FsKeysDevice, *FsKeysDevice, *FsKeysDevice) {
	world, a, b, d, _ := newGkmEnclaveAgentRepoWorld(t)
	world.Advance()
	world.Publish()
	world.Place(d)
	return world, a, b, d
}

// An enclave's side of CreateRepo: generation 1 by its wrap, then the activation.
func (self *FsKeysWorld) agentActivates(agent *FsKeysDevice) bool {
	key, err := agent.Client.CurrentRepoKey(self.Ctx, self.RepoId)
	if err != nil || key.Generation() != 1 {
		return false
	}
	self.GroupId = key.GroupId()
	self.Activate()
	return true
}

// A pending hint that names no group: QD-638's, for a repo with no group yet.
func gkmAgentRepoHint(hint *FsKeysHint) bool {
	return hint.Topic == sidecar.PushTopicGkm && hint.Hint.GetKind() == protocol.GkmHintKind_GKM_HINT_PENDING && len(hint.Hint.GetGroupId()) == 0
}

// A tagged agent's repo, still keying: a member device's step forms nothing and alarms nobody, and the agent's own
// creation forms the group, whose generation 1 it signs and wraps to both member devices, which read by their wraps.
func TestGkmAgentRepoATaggedAgentFormsItsOwnGroup(t *testing.T) {
	world := NewFsKeysWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	a := world.AddMember("a", false)
	b := world.AddMember("b", false)
	d := world.AddAgent("d")
	world.Grant(true, a, b, d)
	world.Creator(d)
	world.Admin(a)
	world.Admin(b)
	world.ConfigWriters(a, b)
	world.Advance()
	world.Publish()
	world.Place(d)
	for _, device := range []*FsKeysDevice{a, b} {
		if err := device.Client.FormAgentRepos(world.Ctx); err != nil || world.FormCount() != 0 || len(device.Alarms) != 0 {
			t.Fatalf("%s's step on a tagged agent's repo: %v, %d forms, %d alarms", device.Label, err, world.FormCount(), len(device.Alarms))
		}
	}
	key, err := d.Client.CreateGroup(world.Ctx, &sidecar.GkmCreateGroupArgs{
		NetworkId: sidecar.Id(world.NetworkId), RepoId: world.RepoId, Kind: world.Kind, OwnerMemberId: world.owner(),
	})
	if err != nil {
		t.Fatalf("the agent's creation: %v", err)
	}
	world.GroupId = key.GroupId()
	world.Activate()
	if signerId := world.Generation(1).SignerId; world.FormCount() != 1 || signerId != d.SidecarId() {
		t.Errorf("%d forms, generation 1 signed by %s, not the agent", world.FormCount(), signerId)
	}
	form := world.Form(1)
	if form.GetAuth() == nil || form.GetAuth().GetVersion() != world.Log.Tip().Pin().GetVersion() {
		t.Errorf("the creation's form does not carry its signer's state")
	}
	for _, device := range []*FsKeysDevice{a, b} {
		if !world.WrapRecipients(1)[device.SidecarId()] {
			t.Errorf("generation 1 holds no ReaderWrap to %s", device.Label)
		}
		world.convergesOn(device, 1)
	}
}

// No device of the sponsor online: the repo stays keying and the enclave holds nothing; once one returns and acts, the
// enclave activates.
func TestGkmAgentRepoStaysKeyingUntilAMemberDeviceReturns(t *testing.T) {
	world, a, b, d := newPlacedGkmEnclaveAgentRepo(t)
	a.Offline = true
	b.Offline = true
	world.Advance()
	if world.agentActivates(d) || world.RepoState() != protocol.EvsRepoState_EVS_REPO_KEYING || world.FormCount() != 0 {
		t.Fatal("the enclave's repo moved with no member device online")
	}
	b.Offline = false
	b.Take(world.Log.Tip())
	if err := b.Client.FormAgentRepos(world.Ctx); err != nil {
		t.Fatalf("the returning member device's step: %v", err)
	}
	if !world.agentActivates(d) {
		t.Fatal("the enclave does not activate once a member device returned")
	}
}

// Two devices of the sponsor act at once: b's creation reaches gkm just after a's, and gkm's 409 at the repo's first
// form ends b's, which discards its draft; one group stands, a's.
func TestGkmAgentRepoTwoMemberDevicesRacingLeaveOneGroup(t *testing.T) {
	world, a, b, d := newPlacedGkmEnclaveAgentRepo(t)
	raced := false
	b.Transport.Before = func(request *http.Request) FsKeysFault {
		if request.Method == http.MethodPost && request.URL.Path == "/gkm/groups" && !raced {
			raced = true
			if err := a.Client.FormAgentRepos(world.Ctx); err != nil {
				t.Errorf("a's step: %v", err)
			}
		}
		return FsKeysFaultNone
	}
	if err := b.Client.FormAgentRepos(world.Ctx); err != nil {
		t.Fatalf("the loser's step: %v", err)
	}
	if !raced || world.FormCount() != 1 {
		t.Fatalf("the race: %v, %d forms", raced, world.FormCount())
	}
	if !world.agentActivates(d) {
		t.Fatal("the enclave does not activate")
	}
	if signerId := world.Generation(1).SignerId; signerId != a.SidecarId() {
		t.Errorf("the group that stands is not a's: generation 1 is signed by %s", signerId)
	}
	// b holds nothing of its own draft: it reads the group that stands, by a's wrap
	world.convergesOn(b, 1)
}

// The device judges the RepoCreate first: a repo an enclave bound to another member than its sponsor gets no group, the
// device raises refused naming the enclave once for the state, and the repo stays keying.
func TestGkmAgentRepoWhoseRepoCreateTheMemberRefusesStaysKeying(t *testing.T) {
	world, a, _, d, _ := newGkmEnclaveAgentRepoWorld(t)
	d.row.MemberId = world.NewMember().Bytes()
	world.Advance()
	world.Publish()
	world.Place(d)
	for range 2 {
		if err := a.Client.FormAgentRepos(world.Ctx); err != nil {
			t.Fatalf("the member device's step: %v", err)
		}
	}
	if world.FormCount() != 0 || world.RepoState() != protocol.EvsRepoState_EVS_REPO_KEYING {
		t.Fatalf("a refused RepoCreate's repo moved")
	}
	refusals := 0
	for _, alarm := range a.Alarms {
		if alarm.Kind == sidecar.GkmAlarmRefused && alarm.RepoId == world.RepoId && alarm.SidecarId == d.SidecarId() {
			refusals += 1
		}
	}
	if refusals != 1 {
		t.Errorf("%d refusals naming the RepoCreate's signer, want 1: %+v", refusals, a.Alarms)
	}
}
