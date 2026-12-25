//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// A person's role changed where a browser runs the core (runRoleAct; owner decision 1316): the person's own key is asked
// for each change, also for one that the network's log asks nothing for, and without its yes nothing is signed.

package sidecar_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestARoleIsChangedInABrowserOnlyWithThePersonsKey(t *testing.T) {
	world := newTestTeamAccessWorld(t)
	client := world.standing(world.running, world.network)
	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	change := func(memberId sidecar.Id, role bridge.MemberRole) error {
		t.Helper()
		plan, err := world.running.PlanRoleChange(memberId, role)
		if err != nil {
			t.Fatal(err)
		}
		_, err = world.running.SignRoleChange(ctx, memberId, role, plan.Digest, sidecar.SidecarActConfirmed, nil)
		return err
	}

	// one signature by the log's rules, and one that this device's lack of a presence key leaves uncovered
	asked := []sidecar.HarnessSave{}
	world.running.SetHarnessSavePresence(func(ctx context.Context, step *sidecar.HarnessSaveStep) sidecar.SidecarPresenceCheck {
		asked = append(asked, step.Save)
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
	world.standing(world.running, world.network)
	if role := client.State().Member(world.sam).GetRole(); role != bridge.MemberRole_MEMBER_ROLE_AUDITOR {
		t.Errorf("the role is %s", role)
	}
}
