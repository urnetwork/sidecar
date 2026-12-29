//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Where a browser runs the core, a role that follows a group goes from who left it without the person's key (owner decision
// 1660), and nothing else of a Team does (owner decision 1316).

package sidecar_test

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestABrowserTakesARoleFromWhoLeftAndAsksForAllElse(t *testing.T) {
	world := newTestDirectoryLeaveWorld(t)
	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	// nobody answers
	asked := 0
	world.running.SetHarnessSavePresence(func(ctx context.Context, step *sidecar.HarnessSaveStep) sidecar.SidecarPresenceCheck {
		asked += 1
		return nil
	})
	pass, err := world.pass(ctx, func(sidecar.Id) error { return nil })
	if err != nil || pass.Left != 2 || pass.Failed != 0 || pass.Removed != 2 {
		t.Errorf("the pass did %+v: %v", pass, err)
	}
	if asked != 0 {
		t.Errorf("the pass asked for the key %d times", asked)
	}
	for memberId, address := range world.addresses() {
		if role := world.role(memberId); role != bridge.MemberRole_MEMBER_ROLE_MEMBER {
			t.Errorf("%s is %s", address, role)
		}
	}
	if people := world.designers(); len(people) != 0 {
		t.Errorf("the policy's group still has %q", people)
	}

	// ada makes dana an Admin, which waits for this device's signature
	world.network.Propose(world.adaDevice, bridge.SignedType_SIGNED_ADMIN_SET, world.adminSet(world.ada, world.ben, world.dana))
	world.client = world.standing(world.running, world.network)

	const confirmed = sidecar.SidecarActConfirmed
	design, address := world.network.Id("the role Design"), world.addresses()[world.sam]
	unsent := func(ctx context.Context, statement []byte) error {
		t.Error("the server was asked before the person's key was")
		return nil
	}
	acts := []struct {
		label string
		sign  func() error
	}{
		{"a person's role", func() error {
			plan, err := world.running.PlanRoleChange(world.sam, bridge.MemberRole_MEMBER_ROLE_AUDITOR, address)
			if err != nil {
				return err
			}
			_, err = world.running.SignRoleChange(ctx, world.sam, bridge.MemberRole_MEMBER_ROLE_AUDITOR, address, plan.Digest, confirmed, nil)
			return err
		}},
		{"the group that a role follows", func() error {
			const role = sidecar.TeamAccessRoleBuiltIn + ":auditor"
			plan, err := world.running.PlanRoleFollow(role, "")
			if err != nil {
				return err
			}
			_, err = world.running.SignRoleFollow(ctx, role, "", plan.Digest, confirmed, nil)
			return err
		}},
		{"an own role's rights", func() error {
			people, addresses := []sidecar.Id{world.sam}, map[sidecar.Id]string{world.sam: address}
			plan, err := world.running.PlanRoleRights(design, sidecar.MemberRightRead, people, addresses)
			if err != nil {
				return err
			}
			_, err = world.running.SignRoleRights(ctx, design, sidecar.MemberRightRead, people, addresses, plan.Digest, confirmed, nil)
			return err
		}},
		{"another admin's change", func() error {
			access, err := world.running.TeamAccess()
			if err != nil {
				return err
			}
			if len(access.Proposals) != 1 {
				t.Fatalf("%d changes wait", len(access.Proposals))
			}
			waiting := access.Proposals[0]
			_, err = world.running.CosignTeamProposal(ctx, waiting.ProposalId, world.addresses(), waiting.Digest, confirmed, nil)
			return err
		}},
		{"a person's removal", func() error {
			shown, err := world.running.PlanMemberRemoval(ctx, world.sam, address)
			if err != nil {
				return err
			}
			_, err = world.running.RemoveMember(ctx, shown, nil, unsent)
			return err
		}},
		{"the end of a person's access", func() error {
			shown, err := world.running.PlanMemberSuspension(world.sam, address, true)
			if err != nil {
				return err
			}
			return world.running.SuspendMember(ctx, shown, nil, unsent)
		}},
	}
	before := world.network.State().Pin().GetVersion()
	for _, act := range acts {
		asked = 0
		if err := act.sign(); !errors.Is(err, sidecar.ErrSidecarActPresence) || asked != 1 {
			t.Errorf("%s asked for the key %d times: %v", act.label, asked, err)
		}
	}
	world.network.Sync()
	if after := world.network.State().Pin().GetVersion(); after != before {
		t.Errorf("without the person's key the log went from %d to %d", before, after)
	}
}
