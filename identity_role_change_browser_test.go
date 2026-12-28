//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// A person's role changed where a browser runs the core (runRoleAct; owner decision 1316): the person's own key is asked
// for each change, also for one that the network's log asks nothing for, and without its yes nothing is signed.

package sidecar_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestARoleIsChangedInABrowserOnlyWithThePersonsKey(t *testing.T) {
	world := newTestTeamAccessWorld(t)
	client := world.standing(world.running, world.network)
	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	addresses := map[sidecar.Id]string{world.sam: "sam@team.example", world.dana: "dana@team.example"}
	change := func(memberId sidecar.Id, role bridge.MemberRole) error {
		t.Helper()
		plan, err := world.running.PlanRoleChange(memberId, role, addresses[memberId])
		if err != nil {
			t.Fatal(err)
		}
		_, err = world.running.SignRoleChange(ctx, memberId, role, addresses[memberId], plan.Digest, sidecar.SidecarActConfirmed, nil)
		return err
	}

	// one signature by the log's rules, and one that this device's lack of a presence key leaves uncovered
	asked, said := []sidecar.HarnessSave{}, []string{}
	world.running.SetHarnessSavePresence(func(ctx context.Context, step *sidecar.HarnessSaveStep) sidecar.SidecarPresenceCheck {
		asked = append(asked, step.Save)
		said = append(said, testSaveFactsText(step.Facts))
		return nil
	})
	roles := map[sidecar.Id]bridge.MemberRole{world.sam: bridge.MemberRole_MEMBER_ROLE_AUDITOR, world.dana: bridge.MemberRole_MEMBER_ROLE_ADMIN}
	for memberId, role := range roles {
		if err := change(memberId, role); !errors.Is(err, sidecar.ErrSidecarActPresence) {
			t.Errorf("%s without the person's key: %v", role, err)
		}
	}
	if !slices.Equal(asked, []sidecar.HarnessSave{sidecar.HarnessSaveTeamChange, sidecar.HarnessSaveTeamChange}) {
		t.Errorf("asked for %v", asked)
	}
	// each question says who gets which role, from the statement and the signed policy, and never the address that was said
	for memberId, role := range map[sidecar.Id]string{world.sam: "auditor", world.dana: "admin"} {
		if !slices.ContainsFunc(said, func(text string) bool {
			return strings.Contains(text, "member="+memberId.String()) && strings.Contains(text, "role=role_"+role) && strings.Contains(text, "was=role_member")
		}) {
			t.Errorf("nothing says that %s becomes %s: %q", memberId, role, said)
		}
	}
	for memberId := range roles {
		if role := client.State().Member(memberId).GetRole(); role != bridge.MemberRole_MEMBER_ROLE_MEMBER {
			t.Errorf("the role is %s", role)
		}
	}
	if proposals := client.State().OpenProposalIds(); len(proposals) != 0 {
		t.Errorf("%d changes wait", len(proposals))
	}

	// an app asked the person itself
	world.running.SetHarnessSavePresence(nil)
	if err := change(world.sam, bridge.MemberRole_MEMBER_ROLE_AUDITOR); err != nil {
		t.Fatalf("an app's change: %v", err)
	}
	world.network.Sync()
	world.standing(world.running, world.network)
	if role := client.State().Member(world.sam).GetRole(); role != bridge.MemberRole_MEMBER_ROLE_AUDITOR {
		t.Errorf("the role is %s", role)
	}
}

// A browser's removal of the only person who reads a group's mail, held as an app's is before the person's key, the server
// or the log is asked, and done once they said yes to what is lost too (config_member_remove_browser.go).
func TestABrowsersRemovalIsHeldForAnInboxsKeys(t *testing.T) {
	world := newTestTeamAccessWorld(t)
	inboxId := sidecar.NewId()
	world.network.MustLand(world.network.Sign(world.samDevice, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: world.network.Header(), RepoId: inboxId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, Inbox: protocol.RepoInbox_REPO_INBOX_GROUP,
	}))
	client := world.standing(world.running, world.network)
	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	shown, err := world.running.PlanMemberRemoval(ctx, world.sam, "sam@team.example")
	if err != nil {
		t.Fatal(err)
	}
	if inboxes := shown.Plan.Inboxes; len(inboxes) != 1 || inboxes[0].RepoId != inboxId || !inboxes[0].Holds() {
		t.Fatalf("the question names %d inboxes: %+v", len(inboxes), inboxes)
	}
	unsaid, plan := *shown, *shown.Plan
	plan.Inboxes, unsaid.Plan = nil, &plan
	if unsaid.Digest() == shown.Digest() {
		t.Error("a removal that loses an inbox's keys has the digest of one that loses none")
	}
	asked, denied, said := 0, 0, ""
	world.running.SetHarnessSavePresence(func(ctx context.Context, step *sidecar.HarnessSaveStep) sidecar.SidecarPresenceCheck {
		asked, said = asked+1, testSaveFactsText(step.Facts)
		return nil
	})
	deny := func(ctx context.Context, statement []byte) error {
		denied += 1
		return nil
	}
	held := &sidecar.InboxKeysError{}
	if _, err := world.running.RemoveMember(ctx, shown, nil, deny); !errors.As(err, &held) || len(held.Inboxes) != 1 || held.Inboxes[0].RepoId != inboxId {
		t.Fatalf("the removal of an inbox's only reader: %v", err)
	}
	agreed := *shown
	agreed.LoseInboxes = true
	if asked != 0 || denied != 0 || agreed.Digest() != shown.Digest() {
		t.Fatalf("a held removal asked for the key %d times and had the server deny %d times", asked, denied)
	}
	// the loss is agreed to, and the person's key is still asked for
	if _, err := world.running.RemoveMember(ctx, &agreed, nil, deny); !errors.Is(err, sidecar.ErrSidecarActPresence) || asked != 1 || denied != 0 {
		t.Fatalf("without the person's key, asked for %d times, the server denied %d times: %v", asked, denied, err)
	}
	// the page's word on the loss counts for nothing: the sheet names the inbox and what becomes of it
	if !strings.Contains(said, "member="+world.sam.String()) || !strings.Contains(said, "inbox_keys="+sidecar.HarnessSaveWordInboxGroup+"\ninbox_keys="+inboxId.String()+"\ninbox_keys=") {
		t.Errorf("the sheet says %q", said)
	}
	world.running.SetHarnessSavePresence(nil)
	if _, err := world.running.RemoveMember(ctx, &agreed, nil, deny); err != nil || denied != 1 {
		t.Fatalf("a removal by a person who read what is lost, the server denied %d times: %v", denied, err)
	}
	world.network.Sync()
	world.standing(world.running, world.network)
	if client.State().Member(world.sam) != nil {
		t.Error("the person is still a member")
	}
}

// A browser's change that takes an Admin's role away before the admin inbox's keys reached the Owner's device: held until the
// person says that they take the loss, and then the key origin's sheet names that inbox, since a page's word is no proof that
// they were shown it.
func TestABrowsersRoleChangeNamesTheKeysItLoses(t *testing.T) {
	world := newTestTeamAccessWorld(t)
	inboxId := sidecar.NewId()
	world.network.MustLand(world.network.Sign(world.adaDevice, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: world.network.Header(), RepoId: inboxId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, Inbox: protocol.RepoInbox_REPO_INBOX_ADMIN,
	}))
	client := world.standing(world.running, world.network)
	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	const role, address = bridge.MemberRole_MEMBER_ROLE_MEMBER, "ada@team.example"
	plan, err := world.running.PlanRoleChangeWithKeys(ctx, world.ada, role, address)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Inboxes) != 1 || plan.Inboxes[0].RepoId != inboxId || !plan.Held() {
		t.Fatalf("the plan names %d inboxes: %+v", len(plan.Inboxes), plan.Inboxes)
	}
	said := []string{}
	world.running.SetHarnessSavePresence(func(ctx context.Context, step *sidecar.HarnessSaveStep) sidecar.SidecarPresenceCheck {
		said = append(said, testSaveFactsText(step.Facts))
		return nil
	})
	change := func(loseInboxes bool) error {
		_, err := world.running.SignRoleChangeWith(ctx, &sidecar.SidecarRoleChangeArgs{
			MemberId: world.ada, Role: role, Address: address, Digest: plan.Digest, Origin: sidecar.SidecarActConfirmed, LoseInboxes: loseInboxes,
		})
		return err
	}
	if err := change(false); !errors.Is(err, sidecar.ErrInboxKeysLost) || len(said) != 0 {
		t.Fatalf("without a yes to the loss, asked %q: %v", said, err)
	}
	if err := change(true); !errors.Is(err, sidecar.ErrSidecarActPresence) || len(said) != 1 {
		t.Fatalf("without the person's key, asked %q: %v", said, err)
	}
	if !strings.Contains(said[0], "member="+world.ada.String()) || !strings.Contains(said[0], "inbox_keys="+sidecar.HarnessSaveWordInboxAdmin+"\ninbox_keys="+inboxId.String()+"\ninbox_keys=") {
		t.Errorf("the sheet says %q", said[0])
	}
	if member := client.State().Member(world.ada); member.GetRole() != bridge.MemberRole_MEMBER_ROLE_ADMIN || len(client.State().OpenProposalIds()) != 0 {
		t.Errorf("a change that nobody confirmed left %s and %d proposals", member.GetRole(), len(client.State().OpenProposalIds()))
	}
	world.running.SetHarnessSavePresence(nil)
	if err := change(true); err != nil {
		t.Errorf("a change by a person who read what is lost: %v", err)
	}
}

// The lines of a save as text: id=its values.
func testSaveFactsText(facts []*sidecar.ApprovalLine) string {
	texts := []string{}
	for _, line := range facts {
		for _, value := range line.Values {
			if value.Kind == sidecar.ApprovalValueWord {
				texts = append(texts, line.Id+"="+value.Id)
			} else {
				texts = append(texts, line.Id+"="+value.Text)
			}
		}
	}
	return strings.Join(texts, "\n")
}

func TestATeamIsDeletedInABrowserOnlyWithAnOwnersKey(t *testing.T) {
	world := newTestTeamAccessWorld(t)
	client := world.standing(world.running, world.network)
	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	owner, held := world.running.OwnMemberId()
	if !held || client.State().Member(owner).GetRole() != bridge.MemberRole_MEMBER_ROLE_OWNER {
		t.Fatal("this device isn't an Owner's")
	}
	networkId := world.running.Identity().NetworkId
	asked := []sidecar.HarnessSave{}
	world.running.SetHarnessSavePresence(func(ctx context.Context, step *sidecar.HarnessSaveStep) sidecar.SidecarPresenceCheck {
		asked = append(asked, step.Save)
		return nil
	})
	if err := world.running.ConfirmTeamDeletion(ctx, networkId, "northwind", owner); !errors.Is(err, sidecar.ErrSidecarActPresence) {
		t.Errorf("without the person's key: %v", err)
	}
	if !slices.Equal(asked, []sidecar.HarnessSave{sidecar.HarnessSaveTeamDelete}) {
		t.Errorf("asked for %v", asked)
	}
	// somebody else's name, and another network, ask nobody
	for _, target := range [][2]sidecar.Id{{networkId, world.dana}, {world.dana, owner}} {
		if err := world.running.ConfirmTeamDeletion(ctx, target[0], "northwind", target[1]); !errors.Is(err, sidecar.ErrSidecarApprovalAuthority) {
			t.Errorf("%v: %v", target, err)
		}
	}
	if len(asked) != 1 {
		t.Errorf("asked %d times", len(asked))
	}

	// an app asked the person itself
	world.running.SetHarnessSavePresence(nil)
	if err := world.running.ConfirmTeamDeletion(ctx, networkId, "northwind", owner); err != nil {
		t.Errorf("an app's deletion: %v", err)
	}
}
