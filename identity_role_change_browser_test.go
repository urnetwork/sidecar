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
