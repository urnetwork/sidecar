//go:build !sidecar_http && !js && !ios_extension

package sidecar

import (
	"context"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An Owner takes an Admin's role away before the admin inbox's key reached the Owner's device: the change is held until
// the key is here or the Owner read what may be lost. A role that goes on reading the inbox looks for no key.
func TestRoleChangeIsHeldForTheAdminInboxsKeys(t *testing.T) {
	net := newTestConfigNet(t)
	admin := net.admitAdmin("demoted admin")
	adminInbox := net.inbox(admin, "the admin inbox", protocol.RepoInbox_REPO_INBOX_ADMIN)
	sidecar, _, _ := newTestMemberRoleSidecar(t, net, net.owner)
	sidecar.revokePlans.settings = defaultSidecarRevokePlanSettings()
	sidecar.revokePlans.settings.inboxKeyWait = 0
	looks := 0
	keyErr := ErrGkmUnavailable
	sidecar.revokePlans.inboxKeyHeld = func(ctx context.Context, repoId Id) error {
		looks += 1
		return keyErr
	}
	held := &InboxKeysError{}
	if err := sidecar.holdRoleChange(t.Context(), admin.memberId, testRoleMember, false); !errors.As(err, &held) || len(held.Inboxes) != 1 ||
		held.Inboxes[0].RepoId != adminInbox || held.Inboxes[0].Keys != InboxKeysWaiting {
		t.Fatalf("a role taken away before the key came: %v", err)
	}
	inboxes, err := sidecar.roleKeysLost(t.Context(), admin.memberId, testRoleMember)
	plan := &SidecarRolePlan{Inboxes: InboxKeysAnswersOf(inboxes)}
	if err != nil || !plan.Held() || plan.Inboxes[0].RepoId != adminInbox || plan.Inboxes[0].Inbox != "admin" || plan.Inboxes[0].Notice != inboxes[0].Notice() {
		t.Errorf("the plan doesn't say what holds the change: %+v, %v", plan, err)
	}
	if looks != 2 {
		t.Errorf("looked for the key %d times", looks)
	}
	if inboxes, err := sidecar.roleKeysLost(t.Context(), admin.memberId, bridge.MemberRole_MEMBER_ROLE_OWNER); err != nil || len(inboxes) != 0 || looks != 2 {
		t.Errorf("a role that goes on reading the inbox: %d rows after %d looks, %v", len(inboxes), looks, err)
	}
	if err := sidecar.holdRoleChange(t.Context(), admin.memberId, testRoleMember, true); err != nil {
		t.Errorf("a person who read what is lost: %v", err)
	}
	keyErr = nil
	if err := sidecar.holdRoleChange(t.Context(), admin.memberId, testRoleMember, false); err != nil {
		t.Errorf("with the key here: %v", err)
	}
	if err := sidecar.holdRoleChange(t.Context(), NewId(), testRoleMember, false); !errors.Is(err, ErrSidecarRoleMember) {
		t.Errorf("nobody of the network: %v", err)
	}
}

// A page that says that the person takes the loss is no proof of it: where the key origin's sheet can't name the inbox whose
// keys the change may take along, as on a device that can't read the policy now, nobody is asked and nothing is signed.
func TestARoleChangeWhoseLossNoSheetSaysIsSignedByNobody(t *testing.T) {
	net := newTestConfigNet(t)
	admin := net.admitAdmin("demoted admin")
	adminInbox := net.inbox(admin, "the admin inbox", protocol.RepoInbox_REPO_INBOX_ADMIN)
	sidecar, authority, deltaApi := newTestMemberRoleSidecar(t, net, net.owner)
	authority.edit(func() {
		authority.sidecars[net.owner.sidecarId] = &AclSidecar{Row: &bridge.SidecarRow{SidecarId: net.owner.sidecarId.Bytes()}, MemberId: net.ownerMemberId}
	})
	sidecar.revokePlans.settings = defaultSidecarRevokePlanSettings()
	sidecar.revokePlans.settings.inboxKeyWait = 0
	keyErr := ErrGkmUnavailable
	sidecar.revokePlans.inboxKeyHeld = func(ctx context.Context, repoId Id) error { return keyErr }
	plan, err := sidecar.planRoleChange(admin.memberId, testRoleMember, nil)
	if err != nil {
		t.Fatal(err)
	}
	said := [][]string{}
	sidecar.SetHarnessSavePresence(func(ctx context.Context, step *HarnessSaveStep) SidecarPresenceCheck {
		said = append(said, testFactTexts(step.Facts))
		return nil
	})
	change := func(loses bool) error {
		_, err := sidecar.signRoleChange(t.Context(), admin.memberId, testRoleMember, nil, plan.Digest, loses, SidecarActConfirmed, nil)
		return err
	}
	if err := change(false); !errors.Is(err, ErrInboxKeysLost) || len(said) != 0 {
		t.Errorf("without a yes to the loss, asked %q: %v", said, err)
	}
	if err := change(true); !errors.Is(err, ErrInboxKeysLost) || len(said) != 0 {
		t.Errorf("with a yes to a loss that no sheet names, asked %q: %v", said, err)
	}

	// what no line says is asked of nobody
	act, err := sidecar.newAct(SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	if act.losses = []*InboxKeys{{RepoId: adminInbox, Inbox: protocol.RepoInbox_REPO_INBOX_ADMIN}}; act.saysLosses() {
		t.Error("an act that nothing says is said to name what it loses")
	}
	if posts := deltaApi.postsSoFar(); len(posts) != 0 {
		t.Errorf("%d statements were signed", len(posts))
	}
}

// Another admin who reads the changes that wait is told by each what it may take along, by the change's own id, and what
// they sign is the same with and without that.
func TestAWaitingChangeNamesTheKeysItMayTakeAlong(t *testing.T) {
	inbox := &InboxKeys{RepoId: NewId(), Inbox: protocol.RepoInbox_REPO_INBOX_ADMIN, Keys: InboxKeysWaiting}
	taking, other := make([]byte, 32), make([]byte, 32)
	taking[0], other[0] = 1, 2
	access := &TeamAccess{}
	for _, proposalId := range [][]byte{taking, other} {
		access.Proposals = append(access.Proposals, &TeamAccessProposal{ProposalId: hex.EncodeToString(proposalId), Change: TeamAccessChangeRoles})
	}
	before := teamAccessProposalDigest(access.Proposals[0])
	access.nameLostKeys([]*MemberProposal{{ProposalId: other}, {ProposalId: taking, Inboxes: []*InboxKeys{inbox}}, {ProposalId: make([]byte, 32), Inboxes: []*InboxKeys{inbox}}})
	if lost := access.Proposals[0].Inboxes; len(lost) != 1 || lost[0].RepoId != inbox.RepoId || lost[0].Notice != inbox.Notice() || len(access.Proposals[1].Inboxes) != 0 {
		t.Errorf("what the changes take along: %+v, %+v", lost, access.Proposals[1].Inboxes)
	}
	if after := teamAccessProposalDigest(access.Proposals[0]); after != before {
		t.Error("a key that is still on its way makes it another change to sign")
	}
	for change, takes := range map[*TeamAccessProposal]bool{
		{Change: TeamAccessChangeRoles}: true, {Change: TeamAccessChangeMemberRemove}: true, {Change: TeamAccessChangeMemberAdmit, RoleBefore: "auditor"}: true,
		{Change: TeamAccessChangeMemberAdmit}: false, {Change: TeamAccessChangeDeviceAdmit}: false, {Change: TeamAccessChangeRoleRights}: false,
	} {
		if change.takesKeys() != takes {
			t.Errorf("%s of a %q: %t", change.Change, change.RoleBefore, change.takesKeys())
		}
	}
}
